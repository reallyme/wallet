// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded, holder-scoped enumeration of authenticated inventory metadata.

use core::num::NonZeroU16;
use reallyme_wallet_types::{
    CredentialFormat, CredentialInventoryExpiryWindow, CredentialRecordId, CredentialStatus,
    KeyHandleId, RecordRevision, UnixTimestamp,
};
use zeroize::ZeroizeOnDrop;

use crate::{CredentialInventoryStore, StorageError, StorageErrorReason, StorageResult};

/// Scope and keyset bounds applied by the provider before reading rows.
pub struct CredentialInventoryPageQuery<'a> {
    /// The authenticated holder key handle, issued by the host authority.
    pub holder: &'a KeyHandleId,
    /// Optional exact format restriction.
    pub format: Option<CredentialFormat>,
    /// Maximum summaries to return, from 1 through 64, excluding one optional lookahead.
    pub limit: NonZeroU16,
    /// Exclusive lower bound in credential identifier ASCII byte order.
    pub after: Option<&'a CredentialRecordId>,
    /// The inventory generation established by the first page.
    pub generation: Option<RecordRevision>,
}

/// Minimal authenticated inventory metadata returned to the Wallet runtime.
#[derive(ZeroizeOnDrop)]
pub struct CredentialInventoryListRow {
    /// Stable local credential identifier.
    pub id: CredentialRecordId,
    /// Holder binding authenticated alongside the record.
    pub holder: KeyHandleId,
    /// Credential envelope format.
    pub format: CredentialFormat,
    /// Last committed credential status.
    pub status: CredentialStatus,
    /// Time at which receipt validation succeeded.
    pub received_at: UnixTimestamp,
    /// Issuer-authenticated exclusive validity deadline, or absence when unknown.
    pub issuer_valid_until: Option<UnixTimestamp>,
}

/// One consistent, bounded read from full-record inventory.
pub struct CredentialInventoryListPage {
    /// Nonzero generation for the selected Wallet Unit and holder, read in the same snapshot.
    pub generation: RecordRevision,
    /// Rows in ascending ASCII order with no duplicate identifiers.
    pub rows: Vec<CredentialInventoryListRow>,
    /// Whether another matching row exists in the same snapshot.
    pub has_more: bool,
}

/// Optional read capability over the configured full-record inventory.
///
/// Use one read snapshot for the generation, scope checks and summaries. A
/// generation must never be reused for this Wallet Unit and holder, including
/// after restore. Update it atomically on changes affecting that holder's
/// membership, binding, ordering, or returned metadata. Reassignment advances
/// the affected holders' generations. Other holders' changes must not invalidate
/// this holder's cursors.
/// A continuation against another generation returns `RevisionConflict`.
/// Select only authenticated records for the named holder within the store's
/// bound Wallet Unit. Omit tombstones, legacy payload-only records and records
/// without an authenticated holder. Filter and limit within storage before
/// materializing results. Read or authenticate at most `limit + 1` matching
/// rows. Authenticate the local record identity, schema and summary fields
/// before returning them. Return a read error for integrity or provider failure
/// and never convert it into an empty page. A provider may read the canonical
/// full record internally, but the caller receives no payload or key material.
pub trait CredentialInventoryPageStore: CredentialInventoryStore {
    /// Read one page, with at most one lookahead used to set `has_more`.
    fn read_credential_inventory_page(
        &mut self,
        query: &CredentialInventoryPageQuery<'_>,
    ) -> StorageResult<CredentialInventoryListPage>;

    /// Read a page of locally recorded revoked credentials. Select Revoked in
    /// the authorized snapshot before applying the limit and computing lookahead.
    /// The default refuses the request because filtering a returned page cannot
    /// establish which matching records the provider skipped.
    fn read_revoked_credential_inventory_page(
        &mut self,
        _query: &CredentialInventoryPageQuery<'_>,
    ) -> StorageResult<CredentialInventoryListPage> {
        Err(StorageError::new(StorageErrorReason::UnsupportedQuery))
    }

    /// Select records with known expiry inside the window and apply the other
    /// filters in the same snapshot, before both page limit and lookahead.
    /// If `revoked_only` is true, also select only local Revoked records.
    /// Missing expiry never matches and cannot be replaced by receipt time or
    /// an admission decision deadline. Unsupported stores must refuse the query.
    fn read_credential_inventory_page_in_expiry_window(
        &mut self,
        _query: &CredentialInventoryPageQuery<'_>,
        _window: CredentialInventoryExpiryWindow,
        _revoked_only: bool,
    ) -> StorageResult<CredentialInventoryListPage> {
        Err(StorageError::new(StorageErrorReason::UnsupportedQuery))
    }
}
