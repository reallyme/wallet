// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Mutex, MutexGuard,
    },
};

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::wallet_attestation_revocation::{
    decode_wallet_attestation_revocation_record, encode_wallet_attestation_revocation_record,
};
use reallyme_wallet_storage::{
    OperationIdempotencyKey, StorageError, StorageErrorReason, StorageResult,
    WalletAttestationRevocationStore, WalletAttestationRevocationTransaction,
};

use super::{target, PROVIDER};

static FIXTURE_DIRECTORY_ID: AtomicUsize = AtomicUsize::new(0);

pub(super) struct Directory(PathBuf);

impl Directory {
    pub(super) fn create() -> Self {
        let id = FIXTURE_DIRECTORY_ID.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("wallet-revocation-{}-{id}", std::process::id()));
        fs::create_dir(&path).expect("new test fixture directory");
        Self(path)
    }

    pub(super) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Test store for one assignment. A single file keeps the assignment
/// transition, original attempt, and outbox completion in one durable image.
pub(super) struct Store<'a> {
    directory: &'a Path,
    lock: Mutex<()>,
    pub(super) lose_commit_response: AtomicBool,
    pub(super) writes: AtomicUsize,
}

impl<'a> Store<'a> {
    pub(super) fn open(directory: &'a Path) -> Self {
        Self {
            directory,
            lock: Mutex::new(()),
            lose_commit_response: AtomicBool::new(false),
            writes: AtomicUsize::new(0),
        }
    }

    fn load(&self) -> StorageResult<Option<pb::WalletAttestationRevocationRecord>> {
        let wire = match fs::read(self.directory.join("record.pb")) {
            Ok(wire) => wire,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(read_rejected()),
        };
        let wire = zeroize::Zeroizing::new(wire);
        decode_wallet_attestation_revocation_record(&wire)
            .map(Some)
            .map_err(|_| read_rejected())
    }

    fn persist(&self, record: &pb::WalletAttestationRevocationRecord) -> StorageResult<()> {
        let wire =
            encode_wallet_attestation_revocation_record(record).map_err(|_| write_rejected())?;
        let staging = self.directory.join("staging.pb");
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staging)
            .map_err(|_| write_rejected())?;
        file.write_all(&wire).map_err(|_| write_rejected())?;
        file.sync_all().map_err(|_| write_rejected())?;
        fs::rename(staging, self.directory.join("record.pb")).map_err(|_| write_rejected())?;
        File::open(self.directory)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| write_rejected())?;
        self.writes.fetch_add(1, Ordering::SeqCst);
        if self.lose_commit_response.swap(false, Ordering::SeqCst) {
            return Err(write_rejected());
        }
        Ok(())
    }
}

impl WalletAttestationRevocationStore for Store<'_> {
    fn read_attestation_revocation(
        &self,
        provider_trust_source_id: &[u8; 32],
        key: &OperationIdempotencyKey,
    ) -> StorageResult<Option<pb::WalletAttestationRevocationRecord>> {
        if provider_trust_source_id != &PROVIDER {
            return Err(read_rejected());
        }
        let _guard = self.lock.lock().map_err(|_| read_rejected())?;
        Ok(find_attempt(self.load()?, key))
    }

    fn begin_attestation_revocation(
        &self,
        provider_trust_source_id: &[u8; 32],
    ) -> StorageResult<Box<dyn WalletAttestationRevocationTransaction + '_>> {
        if provider_trust_source_id != &PROVIDER {
            return Err(read_rejected());
        }
        let guard = self.lock.lock().map_err(|_| read_rejected())?;
        Ok(Box::new(Transaction {
            store: self,
            _guard: guard,
            staged: None,
        }))
    }
}

struct Transaction<'a> {
    store: &'a Store<'a>,
    _guard: MutexGuard<'a, ()>,
    staged: Option<pb::WalletAttestationRevocationRecord>,
}

impl Transaction<'_> {
    fn assignment(&self) -> StorageResult<pb::WalletAttestationAssignmentRecord> {
        let mut current = target();
        let state = if self.store.load()?.is_some() {
            current.assignment_revision = current
                .assignment_revision
                .checked_add(1)
                .ok_or_else(read_rejected)?;
            pb::WalletAttestationAssignmentState::Revoked
        } else {
            pb::WalletAttestationAssignmentState::Active
        };
        Ok(pb::WalletAttestationAssignmentRecord::default()
            .with_target(current)
            .with_state(state))
    }
}

impl WalletAttestationRevocationTransaction for Transaction<'_> {
    fn read_attempt(
        &mut self,
        key: &OperationIdempotencyKey,
    ) -> StorageResult<Option<pb::WalletAttestationRevocationRecord>> {
        Ok(find_attempt(self.store.load()?, key))
    }

    fn read_assignment(
        &mut self,
        _: &pb::WalletAttestationRevocationTarget,
    ) -> StorageResult<Option<pb::WalletAttestationAssignmentRecord>> {
        // Return the held assignment so the adapter has to compare every field.
        self.assignment().map(Some)
    }

    fn stage_revocation(
        &mut self,
        expected: &pb::WalletAttestationAssignmentRecord,
        revoked: &pb::WalletAttestationAssignmentRecord,
        attempt: &pb::WalletAttestationRevocationRecord,
    ) -> StorageResult<()> {
        if &self.assignment()? != expected || self.store.load()?.is_some() {
            return Err(StorageError::new(StorageErrorReason::RevisionConflict));
        }
        let next = target()
            .assignment_revision
            .checked_add(1)
            .ok_or_else(write_rejected)?;
        assert_eq!(
            revoked.target.as_option(),
            Some(&target().with_assignment_revision(next))
        );
        assert_eq!(
            revoked.state.as_known(),
            Some(pb::WalletAttestationAssignmentState::Revoked)
        );
        self.staged = Some(attempt.clone());
        Ok(())
    }

    fn stage_publication_receipt(
        &mut self,
        expected: &pb::WalletAttestationRevocationRecord,
        receipt: &pb::WalletAttestationRevocationReceipt,
    ) -> StorageResult<()> {
        if self.store.load()?.as_ref() != Some(expected) || expected.receipt.is_set() {
            return Err(StorageError::new(StorageErrorReason::RevisionConflict));
        }
        self.staged = Some(expected.clone().with_receipt(receipt.clone()));
        Ok(())
    }

    fn commit(
        self: Box<Self>,
        check_authority: &mut dyn FnMut() -> StorageResult<()>,
    ) -> StorageResult<()> {
        check_authority()?;
        self.store
            .persist(self.staged.as_ref().ok_or_else(write_rejected)?)
    }
}

fn find_attempt(
    record: Option<pb::WalletAttestationRevocationRecord>,
    key: &OperationIdempotencyKey,
) -> Option<pb::WalletAttestationRevocationRecord> {
    record.filter(|record| {
        record
            .intent
            .as_option()
            .is_some_and(|intent| intent.idempotency_key.as_slice() == key.as_bytes())
    })
}

fn read_rejected() -> StorageError {
    StorageError::new(StorageErrorReason::ReadRejected)
}

fn write_rejected() -> StorageError {
    StorageError::new(StorageErrorReason::WriteRejected)
}
