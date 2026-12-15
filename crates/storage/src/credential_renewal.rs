// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Protected inventory and receipt transaction for holder credential renewal.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_types::{CredentialRecord, NonEmptyIdentifier, UnixTimestamp, Versioned};

use crate::{StorageResult, WalletImportCommitWindow};

/// Verified renewal to commit with its original protected receipt.
pub struct WalletCredentialRenewalWrite<'a> {
    /// Exact challenged renewal and protected predecessor revision.
    pub operation: &'a pb::CredentialRenewalOperation,
    /// Authenticated and sealed successor at the same local credential ID.
    pub successor: &'a CredentialRecord,
    /// SHA-256 of the exact verified successor envelope.
    pub successor_sha256: &'a [u8; 32],
    /// SHA-256 of the exact issuer-authenticated renewal receipt bytes.
    pub issuer_receipt_sha256: &'a [u8; 32],
    /// Verified issuer receipt commit time, strictly before predecessor expiry.
    pub issuer_committed_at: UnixTimestamp,
    /// Trusted successor verification and authority window for durable commit.
    pub window: WalletImportCommitWindow,
}

/// Operations within one protected transaction for the exact renewal target.
pub trait WalletCredentialRenewalTransaction {
    /// Read trusted time independently of the response and receipt.
    fn trusted_now(&mut self) -> StorageResult<UnixTimestamp>;

    /// Read the installation-local renewal checkpoint, authenticating absence.
    fn checkpoint(&mut self) -> StorageResult<Option<pb::CredentialRenewalCheckpoint>>;

    /// Admit or advance only the exact pending stage. Recheck the live grant,
    /// expected predecessor revision and signed expiry through durability.
    /// A fresh stage may commit only before predecessor expiry.
    fn advance_pending_checkpoint(
        &mut self,
        proposed: &pb::CredentialRenewalCheckpoint,
    ) -> StorageResult<()>;

    /// Read the exact protected predecessor for a pending attempt.
    fn read_predecessor(&mut self) -> StorageResult<Versioned<CredentialRecord>>;

    /// Replace the exact predecessor, retire its presentation copies and
    /// commit the original renewal receipt atomically. Only an authenticated
    /// receipt issued before predecessor expiry can authorize adoption after
    /// expiry. Recheck the successor verification window, live renewal grant
    /// and unchanged challenged operation at the durable commit decision.
    fn commit_successor(
        &mut self,
        write: &WalletCredentialRenewalWrite<'_>,
    ) -> StorageResult<pb::CredentialRenewalCommit>;
}

/// Native provider capability for holder renewal under a live session fence.
/// Scope storage to the authenticated Wallet Instance, principal or delegation,
/// and exact renewal retry key. Require active Wallet lifecycle and a current
/// renewal grant even for a read-only terminal replay. Keep the grant live
/// through durable commit and result release. Roll back staged state when
/// the callback, clock or authority fails before durability. Preserve the
/// original receipt if result delivery fails after commit.
pub trait WalletCredentialRenewalStore {
    /// Wallet Instance selected by the owning installer.
    fn bound_wallet_instance_id(&self) -> &NonEmptyIdentifier;

    /// Run one authorized, synchronous transaction for the exact target.
    /// Issuer interaction and evidence verification run outside the writer.
    fn transact_credential_renewal<T>(
        &mut self,
        target: &pb::CredentialRenewalTarget,
        execute: impl FnOnce(&mut dyn WalletCredentialRenewalTransaction) -> StorageResult<T>,
    ) -> StorageResult<T>;
}
