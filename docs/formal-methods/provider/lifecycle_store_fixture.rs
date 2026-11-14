// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared lifecycle data and record protection for provider integration tests.

use std::path::Path;

use reallyme_wallet_lifecycle::{
    apply_wallet_lifecycle_event, new_wallet_lifecycle, WalletLifecycleEvent,
    WalletLifecycleEvidenceKind, WalletLifecycleEvidenceRecord, WalletLifecycleRecord,
};
use reallyme_wallet_proto_codec::decode::decode_wallet_lifecycle_evidence_record;
use reallyme_wallet_storage::WalletLifecycleStore;
use reallyme_wallet_store::{
    open_protected_record, wallet_v1_primary_storage_configuration, RecordProtectionContext,
    WalletLifecycleSqliteStore, WalletRecordDescriptor, WalletRecordProtector,
    WalletRecordSchemaV1,
};
use reallyme_wallet_types::{NonEmptyIdentifier, RecordRevision, UnixTimestamp};
use thiserror::Error;
use vault_types::{ApplicationNamespaceId, SyncDatasetId, SyncPartitionId, SyncWriterStreamId};
use vaultkit_core::{EngineReplicaId, SyncDatasetIdentity, SyncWriterBinding};
use vaultwallet_sqlite_vaultkit::SqliteVaultWalletStore;
use zeroize::Zeroizing;

pub(crate) const WALLET: &str = "wallet-unit";

#[derive(Debug, Error, Clone, Copy)]
pub(crate) enum TestError {
    #[error("fixture setup failed")]
    Fixture,
    #[error("provider operation failed")]
    Provider,
    #[error("crash worker failed")]
    Worker,
    #[error("crash worker timed out")]
    Timeout,
}

pub(crate) struct FixtureProtector;

const FIXTURE_PROTECTION_PREFIX: [u8; 16] = [0xa5; 16];

// This reversible fixture is only for synthetic data. The prefix satisfies
// the provider's minimum protection overhead while testing its transaction.
impl WalletRecordProtector for FixtureProtector {
    type Error = TestError;

    fn seal(
        &self,
        _context: RecordProtectionContext,
        canonical: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, TestError> {
        let capacity = canonical
            .len()
            .checked_add(FIXTURE_PROTECTION_PREFIX.len())
            .ok_or(TestError::Fixture)?;
        let mut protected = Zeroizing::new(Vec::new());
        protected
            .try_reserve_exact(capacity)
            .map_err(|_| TestError::Fixture)?;
        protected.extend_from_slice(&FIXTURE_PROTECTION_PREFIX);
        protected.extend(canonical.iter().map(|byte| byte ^ 0x5a));
        Ok(protected)
    }

    fn open(
        &self,
        _context: RecordProtectionContext,
        protected: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, TestError> {
        let body = protected
            .strip_prefix(&FIXTURE_PROTECTION_PREFIX)
            .ok_or(TestError::Fixture)?;
        let mut canonical = Zeroizing::new(Vec::new());
        canonical
            .try_reserve_exact(body.len())
            .map_err(|_| TestError::Fixture)?;
        canonical.extend(body.iter().map(|byte| byte ^ 0x5a));
        Ok(canonical)
    }
}

pub(crate) fn open_store(path: &Path) -> Result<SqliteVaultWalletStore, TestError> {
    let identity = SyncDatasetIdentity::new(
        [0x20; 32],
        ApplicationNamespaceId::new([0x21; 32]),
        SyncDatasetId::new([0x22; 32]),
    )
    .map_err(|_| TestError::Fixture)?;
    let binding = SyncWriterBinding::new(
        EngineReplicaId::new([0x23; 32]).map_err(|_| TestError::Fixture)?,
        SyncWriterStreamId::new([0x24; 32]),
    )
    .map_err(|_| TestError::Fixture)?;
    let (profile, selection) = wallet_v1_primary_storage_configuration()
        .map_err(|_| TestError::Fixture)?
        .into_parts();
    SqliteVaultWalletStore::open(
        path,
        identity,
        binding,
        SyncPartitionId::new([0x25; 32]),
        profile,
        selection,
    )
    .map_err(|_| TestError::Provider)
}

pub(crate) fn id(value: &str) -> Result<NonEmptyIdentifier, TestError> {
    NonEmptyIdentifier::new(value.to_owned()).map_err(|_| TestError::Fixture)
}

fn timestamp(seconds: i64) -> Result<UnixTimestamp, TestError> {
    UnixTimestamp::from_seconds(seconds).map_err(|_| TestError::Fixture)
}

pub(crate) fn seed(path: &Path) -> Result<(WalletLifecycleRecord, RecordRevision), TestError> {
    let store = open_store(path)?;
    let initial = new_wallet_lifecycle(id(WALLET)?, timestamp(1)?);
    let revision = WalletLifecycleSqliteStore::new(&store, &FixtureProtector)
        .create_wallet_lifecycle(initial.clone())
        .map_err(|_| TestError::Provider)?;
    Ok((initial, revision))
}

pub(crate) fn successor(
    current: WalletLifecycleRecord,
    event: WalletLifecycleEvent,
    evidence_id: &str,
    seconds: i64,
) -> Result<(WalletLifecycleRecord, WalletLifecycleEvidenceRecord), TestError> {
    let evidence = WalletLifecycleEvidenceRecord {
        id: id(evidence_id)?,
        wallet_instance_id: current.wallet_instance_id().clone(),
        kind: WalletLifecycleEvidenceKind::Provisioning,
        event,
        occurred_at: timestamp(seconds)?,
        authority_id: id("authority")?,
        evidence_ref: id("provider-reference")?,
        evidence_digest: vec![0x31; 32],
    };
    let record =
        apply_wallet_lifecycle_event(current, event, evidence.occurred_at, Some(&evidence))
            .map_err(|_| TestError::Fixture)?;
    Ok((record, evidence))
}

pub(crate) fn read_evidence(
    store: &SqliteVaultWalletStore,
    evidence_id: &str,
) -> Result<Option<WalletLifecycleEvidenceRecord>, TestError> {
    let descriptor = WalletRecordDescriptor::derive(
        WalletRecordSchemaV1::WalletLifecycleEvidence,
        evidence_id.as_bytes(),
    )
    .map_err(|_| TestError::Fixture)?;
    let Some(operation) = store
        .read_current_value(descriptor.record_id())
        .map_err(|_| TestError::Provider)?
    else {
        return Ok(None);
    };
    let bytes = open_protected_record(&operation, descriptor, &FixtureProtector)
        .map_err(|_| TestError::Provider)?;
    decode_wallet_lifecycle_evidence_record(&bytes)
        .map(Some)
        .map_err(|_| TestError::Provider)
}
