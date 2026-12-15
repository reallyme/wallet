// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Protected inventory and checkpoint transaction for holder credential refresh.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_types::{CredentialRecord, NonEmptyIdentifier, UnixTimestamp, Versioned};

use crate::{StorageResult, WalletImportCommitWindow};

/// An issuer-verified successor staged at the exact challenged checkpoint.
pub struct WalletCredentialRefreshWrite<'a> {
    /// Previously protected operation, including the exact predecessor revision and digest.
    pub operation: &'a pb::CredentialRefreshOperation,
    /// Verified and sealed replacement for the same selected Wallet-local record.
    pub successor: &'a CredentialRecord,
    /// SHA-256 of the authenticated signed successor envelope.
    pub successor_sha256: &'a [u8; 32],
    /// SHA-256 of the exact authenticated issuer receipt bytes.
    pub issuer_receipt_sha256: &'a [u8; 32],
    /// Trusted verification window to recheck at the durable commit decision.
    pub window: WalletImportCommitWindow,
}

/// Operations within the authenticated refresh transaction for one selected record.
/// Every read and write shares the protected target and live holder scope.
pub trait WalletCredentialRefreshTransaction {
    /// Read trusted time independently of the submitted successor.
    fn trusted_now(&mut self) -> StorageResult<UnixTimestamp>;

    /// Load the exact protected checkpoint, authenticating presence or absence.
    fn checkpoint(&mut self) -> StorageResult<Option<pb::CredentialRefreshCheckpoint>>;

    /// Advance only the exact prepared or challenged checkpoint, or admit the
    /// initial prepared checkpoint. Check the canonical transition against the
    /// protected prior state and prohibit separate terminal writes.
    fn advance_pending_checkpoint(
        &mut self,
        proposed: &pb::CredentialRefreshCheckpoint,
    ) -> StorageResult<()>;

    /// Read the selected predecessor and its exact inventory revision.
    /// Use only for an outstanding attempt after checking the terminal checkpoint.
    fn read_predecessor(&mut self) -> StorageResult<Versioned<CredentialRecord>>;

    /// Replace the selected record at the exact predecessor revision, retire its
    /// predecessor presentation copies, and stage the original committed receipt
    /// in one transaction. Require the exact challenged operation, including its
    /// predecessor digest and the authenticated issuer operation reference.
    /// The signed predecessor retains its issuer validity and status. This
    /// transaction replaces the Wallet-local record and its presentation material.
    /// Recheck the independent clock's window and live authority at commit.
    /// A failure rolls back the record, copy invalidation and checkpoint together.
    fn commit_successor(
        &mut self,
        write: &WalletCredentialRefreshWrite<'_>,
    ) -> StorageResult<pb::CredentialRefreshCommit>;
}

/// Native capability for a durably fenced holder credential refresh.
///
/// The configured provider authenticates the opened Wallet session, holder,
/// and target before invoking the callback. It enforces `RefreshCredential`
/// against active Wallet lifecycle policy and retains the session and holder
/// authority through commit and result handoff, including a read-only replay.
/// Scope checkpoint selection to the authenticated Wallet, principal or delegation,
/// and retry key. Verify the complete immutable target on every access.
/// Select the same protected inventory, presentation copies and installation-local
/// checkpoint store. Roll back staged state on callback, authority or clock
/// failure before durability. Release an acknowledgment only after the new
/// revision and terminal checkpoint are durable together. If result handoff
/// fails after durability, preserve the original receipt for authorized replay.
pub trait WalletCredentialRefreshStore {
    /// Wallet Instance selected by the owning installer.
    fn bound_wallet_instance_id(&self) -> &NonEmptyIdentifier;

    /// Run one synchronous, protected transaction scoped to the exact target.
    /// The callback handles native admitted data; issuer interaction and signature
    /// authentication run outside this storage transaction.
    fn transact_credential_refresh<T>(
        &mut self,
        target: &pb::CredentialRefreshTarget,
        execute: impl FnOnce(&mut dyn WalletCredentialRefreshTransaction) -> StorageResult<T>,
    ) -> StorageResult<T>;
}
