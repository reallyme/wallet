// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Complete, wallet-scoped inventory storage, distinct from payload storage.

use reallyme_wallet_types::{
    CredentialRecord, CredentialRecordId, NonEmptyIdentifier, RecordRevision, Versioned,
};

pub use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1::CredentialInventoryStorageProfile;

use crate::{StorageError, StorageErrorReason, StorageResult};

const FULL_RECORD_LOCAL_SCHEMA_BINDING: &[u8] =
    b"reallyme.wallet.v1/CredentialRecord/local-reference/full-record-v1";

/// Derive the schema commitment fixed by the generated storage profile contract.
/// This domain-separated binding prevents a legacy encrypted payload or a
/// portable record from being interpreted as a complete local inventory record.
pub fn credential_inventory_schema_commitment(
    profile: CredentialInventoryStorageProfile,
) -> StorageResult<[u8; 32]> {
    match profile {
        CredentialInventoryStorageProfile::FullRecordLocalV1 => {
            Ok(crypto_sha2_256::digest(FULL_RECORD_LOCAL_SCHEMA_BINDING).into_bytes())
        }
        CredentialInventoryStorageProfile::Unspecified => {
            Err(StorageError::new(StorageErrorReason::WriteRejected))
        }
    }
}

/// Storage for the complete canonical Wallet credential record.
///
/// Select `CredentialInventoryStorageProfile::FullRecordLocalV1` explicitly.
/// Preserve the existing encrypted-payload store and its schema commitments;
/// it cannot reconstruct authenticated issuer, holder, status or format metadata.
/// A legacy row requires authenticated reimport or an authorized migration,
/// never an implicit conversion or a second live record for the same identifier.
///
/// This capability is an internal storage boundary. A record alone is not
/// admission evidence: the runtime must authenticate the credential and current
/// wallet authority before calling a writer. Public raw record writes remain
/// unavailable. Imports additionally require `WalletCredentialImportStore` to
/// commit the inventory record and exact replay outcome together.
pub trait CredentialInventoryStore {
    /// Return the immutable Wallet Unit selected when this store was configured.
    /// Reads, writes, indexes and presentation copies must share this scope.
    fn bound_wallet_instance_id(&self) -> &NonEmptyIdentifier;

    /// Return the explicitly selected generated storage profile.
    /// An unsupported or unspecified profile must not admit inventory operations.
    fn storage_profile(&self) -> CredentialInventoryStorageProfile;

    /// Create the complete record without replacing an existing or legacy row.
    /// Store canonical `CredentialRecord` bytes under authenticated wallet,
    /// identifier and schema bindings. Return `RecordAlreadyExists` on reuse.
    fn create_credential_record(
        &mut self,
        record: &CredentialRecord,
    ) -> StorageResult<RecordRevision>;

    /// Authenticate, bounded-decode and validate one complete inventory record.
    /// Reject a mismatched identifier, wallet scope or selected schema, and
    /// return the revision of the exact record that was read.
    fn get_credential_record(
        &self,
        id: &CredentialRecordId,
    ) -> StorageResult<Versioned<CredentialRecord>>;

    /// Replace exactly one observed revision, including its status metadata.
    /// Compare and replace atomically; stale or absent revisions return
    /// `RevisionConflict`. The caller supplies authenticated replacement evidence.
    fn compare_and_swap_credential_record(
        &mut self,
        expected_revision: RecordRevision,
        record: &CredentialRecord,
    ) -> StorageResult<RecordRevision>;

    /// Delete or tombstone exactly one revision and burn its presentation copies
    /// in the same transaction. No copy may become claimable after restart.
    fn delete_credential_record(
        &mut self,
        id: &CredentialRecordId,
        expected_revision: RecordRevision,
    ) -> StorageResult<()>;
}

#[cfg(test)]
#[path = "credential_inventory_tests.rs"]
mod tests;
