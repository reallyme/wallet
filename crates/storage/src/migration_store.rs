// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Atomic migration contract for an authoritative Wallet Unit lifecycle store.

use reallyme_wallet_lifecycle::{WalletLifecycleEvidenceRecord, WalletMigrationBinding};
use reallyme_wallet_types::RecordRevision;

use crate::{StorageResult, WalletLifecycleStore};

/// Expected predecessors and authenticated evidence for one Wallet Unit cutover.
pub struct WalletMigrationCutover<'a> {
    /// Identity and attempt binding shared with the destination reservation.
    pub binding: &'a WalletMigrationBinding,
    /// Revision of the active source.
    pub source_revision: RecordRevision,
    /// Revision of the reserved destination.
    pub destination_revision: RecordRevision,
    /// Evidence authorizing the source to begin irreversible withdrawal.
    pub withdrawal: &'a WalletLifecycleEvidenceRecord,
    /// Evidence authorizing the exact destination to complete migration.
    pub activation: &'a WalletLifecycleEvidenceRecord,
}

/// Durable revisions returned by the cutover, including on an exact retry.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct WalletMigrationRevisions {
    /// Committed revision of the withdrawing source.
    pub source: RecordRevision,
    /// Committed revision of the activated destination.
    pub destination: RecordRevision,
}

/// Cutover support for hosts whose operation admission reads one authoritative store.
pub trait WalletMigrationStore: WalletLifecycleStore {
    /// Commit both lifecycle successors and both unique evidence records atomically.
    ///
    /// The host must authenticate both pieces of evidence and check their freshness.
    /// At commit the store checks both expected revisions and the exact reserved
    /// destination. An exact retry of the committed pair returns its revisions while
    /// it is still current. A stale or conflicting call leaves all four records intact.
    fn cutover_wallet_migration(
        &mut self,
        request: WalletMigrationCutover<'_>,
    ) -> StorageResult<WalletMigrationRevisions>;
}
