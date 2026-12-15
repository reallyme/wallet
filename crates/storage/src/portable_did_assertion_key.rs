// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Custody and atomic storage of an authorized portable DID assertion key.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::portable_did_assertion_key::{
    decode_portable_did_assertion_key_envelope, encode_portable_did_assertion_key_envelope,
    validate_portable_did_assertion_key_record, validate_portable_did_assertion_key_template,
};
use reallyme_wallet_types::{NonEmptyIdentifier, RecordRevision, Versioned};
use zeroize::Zeroizing;

use crate::{
    OperationIdempotencyKey, OperationRequestDigest, PortableDidAssertionKeyImportLease,
    StorageError, StorageErrorReason, StorageResult,
};

const AES_KW_OVERHEAD_BYTES: usize = 8;

/// Independently provisioned, Wallet-authorized AES-256-KW custody.
///
/// Implementations resolve the exact Wallet scope, opaque key reference and
/// epoch from trusted configuration. A key reference alone conveys no authority.
/// The KEK stays in custody. Vault unlock and record-protection keys have their
/// own purposes and cannot serve as this KEK.
pub trait WalletPortableDidAssertionKeyProtector {
    /// Wrap validated, canonically aligned plaintext under the admitted KEK.
    fn wrap(
        &self,
        expected: &pb::PortableDidAssertionKeyBindingV1,
        plaintext: &[u8],
    ) -> StorageResult<Zeroizing<Vec<u8>>>;

    /// Unwrap and authenticate under the exact independently admitted KEK.
    fn unwrap_envelope(
        &self,
        expected: &pb::PortableDidAssertionKeyBindingV1,
        ciphertext: &[u8],
    ) -> StorageResult<Zeroizing<Vec<u8>>>;
}

/// Seal the matching record after the host authorizes the existing DID method.
///
/// Identity supplies the independent, trusted binding and the SSI-validated
/// singleton export. No caller-supplied ciphertext or KEK may enter this path.
pub fn seal_portable_did_assertion_key(
    protector: &dyn WalletPortableDidAssertionKeyProtector,
    expected: &pb::PortableDidAssertionKeyBindingV1,
    mut record: pb::PortableKeyStorageRecord,
    envelope: pb::PortableDidAssertionKeyEnvelopeV1,
) -> StorageResult<pb::PortableKeyStorageRecord> {
    validate_portable_did_assertion_key_template(&record, expected)
        .map_err(|_| write_rejected())?;
    if envelope.binding.as_option() != Some(expected) {
        return Err(write_rejected());
    }
    let plaintext =
        encode_portable_did_assertion_key_envelope(envelope).map_err(|_| write_rejected())?;
    let mut wrapped = protector.wrap(expected, &plaintext)?;
    if plaintext.len().checked_add(AES_KW_OVERHEAD_BYTES) != Some(wrapped.len()) {
        return Err(write_rejected());
    }
    record.wrapped_identity_key_set = core::mem::take(&mut *wrapped).into();
    validate_portable_did_assertion_key_record(&record, expected).map_err(|_| write_rejected())?;
    Ok(record)
}

/// Use the canonical SSI export inside a trusted custody callback after reopen.
///
/// Identity must authenticate current Wallet authority and the exact assertion
/// method on the current DID head before calling. The expected binding comes
/// from the original protected admission, and SSI validates the key pair before
/// use. The callback must keep private key material inside the custody provider.
pub fn with_opened_portable_did_assertion_key<T>(
    protector: &dyn WalletPortableDidAssertionKeyProtector,
    expected: &pb::PortableDidAssertionKeyBindingV1,
    record: &pb::PortableKeyStorageRecord,
    use_key: impl FnOnce(&[u8]) -> StorageResult<T>,
) -> StorageResult<T> {
    validate_portable_did_assertion_key_record(record, expected).map_err(|_| read_rejected())?;
    let ciphertext = record.wrapped_identity_key_set.as_slice();
    let plaintext = protector.unwrap_envelope(expected, ciphertext)?;
    if plaintext.len().checked_add(AES_KW_OVERHEAD_BYTES) != Some(ciphertext.len()) {
        return Err(read_rejected());
    }
    let envelope = decode_portable_did_assertion_key_envelope(&plaintext, expected)
        .map_err(|_| read_rejected())?;
    drop(plaintext);
    use_key(envelope.ssi_key_set_export.as_slice())
}

/// One authenticated import intent admitted against trusted Wallet and DID revisions.
pub struct PortableDidAssertionKeyImport<'a> {
    /// Caller-supplied replay key, qualified by the trusted Wallet and principal.
    pub idempotency_key: &'a OperationIdempotencyKey,
    /// Canonical private intent digest, including the binding, principal scope and exact SSI export.
    pub request_digest: &'a OperationRequestDigest,
    /// Original admitted Wallet/DID/method/KEK binding.
    pub binding: &'a pb::PortableDidAssertionKeyBindingV1,
    /// Exact revision of the protected DID projection admitted before the import.
    pub did_revision: RecordRevision,
    /// Exact active Wallet lifecycle revision admitted for this attempt.
    pub lifecycle_revision: RecordRevision,
    /// Stable host-derived acting principal and delegation scope for exact replay.
    pub principal_scope_sha256: &'a [u8; 32],
}

/// The stable receipt of an authorized portable DID key import.
pub struct CommittedPortableDidAssertionKeyImport {
    /// Identity of the protected key record that was created.
    pub key_record_id: NonEmptyIdentifier,
    /// Original nonzero inventory revision produced by the atomic insertion.
    pub key_record_revision: RecordRevision,
}

/// Protected, Wallet-scoped storage for wrapped key imports.
///
/// Keep these records in a protected namespace dedicated to authorized DID imports.
/// Authenticate the binding and retained receipt, preserve replay identities
/// across reopen and detect rollback. Changes to the DID or Wallet lifecycle
/// during a first write must fence the commit. Retry never authorizes a second
/// insertion or restores a revoked key.
pub trait WalletPortableDidAssertionKeyStore {
    /// Wallet Instance bound to all reads and mutations.
    fn bound_wallet_instance_id(&self) -> &NonEmptyIdentifier;

    /// Read the original receipt for this exact scoped operation.
    ///
    /// A different intent using the same key always returns an idempotency conflict.
    /// Check live authority before receipt lookup and at result release, including
    /// authenticated absence. The caller retains the lease through its handoff.
    fn replay_portable_did_assertion_key_import(
        &self,
        lease: &mut PortableDidAssertionKeyImportLease<'_>,
    ) -> StorageResult<Option<CommittedPortableDidAssertionKeyImport>>;

    /// Atomically retain the protected record and original receipt.
    ///
    /// Require the exact DID and lifecycle revisions and an unused key record
    /// identity. Recheck the trusted binding and use `lease.commit_veto()` in
    /// the storage engine’s final commit hook. Reject a conflict without changing
    /// any record or replay outcome. An exact committed retry returns its
    /// original receipt under the same current authority check as a replay read.
    fn commit_portable_did_assertion_key_import(
        &mut self,
        lease: &mut PortableDidAssertionKeyImportLease<'_>,
        record: &pb::PortableKeyStorageRecord,
    ) -> StorageResult<CommittedPortableDidAssertionKeyImport>;

    /// Read the exact authenticated portable key record from this Wallet Instance.
    fn read_portable_did_assertion_key(
        &self,
        key_record_id: &NonEmptyIdentifier,
    ) -> StorageResult<Versioned<pb::PortableKeyStorageRecord>>;
}

const fn write_rejected() -> StorageError {
    StorageError::new(StorageErrorReason::WriteRejected)
}

const fn read_rejected() -> StorageError {
    StorageError::new(StorageErrorReason::ReadRejected)
}

#[cfg(test)]
#[path = "portable_did_assertion_key_tests.rs"]
mod tests;
