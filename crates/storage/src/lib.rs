// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Storage traits for platform-provided encrypted wallet stores.

mod consent_capture;
mod credential_dispatch;
mod credential_import;
mod credential_inventory;
mod error;
mod journal;
mod migration_store;
mod store;
#[cfg(feature = "zk")]
mod zk_artifact_store;

pub use consent_capture::{
    ConsentCaptureStore, ConsentCaptureStoreError, ConsentCaptureStoreErrorReason, ConsentClaim,
};
pub use credential_dispatch::{CredentialDispatchStore, MAX_CREDENTIAL_DISPATCH_BYTES};
pub use credential_import::{
    validate_credential_import_store_binding, WalletCredentialImportStore,
    WalletCredentialImportTransaction, WalletImportCommitDecision, WalletImportCommitWindow,
    WalletImportStorageErrorReason,
};
pub use credential_inventory::{
    credential_inventory_schema_commitment, CredentialInventoryStorageProfile,
    CredentialInventoryStore,
};
pub use error::{StorageError, StorageErrorReason, StorageResult};
pub use journal::{
    OperationIdempotencyKey, OperationJournal, OperationReplayDecision, OperationRequestDigest,
    OperationReservation, OPERATION_IDEMPOTENCY_KEY_LENGTH,
};
pub use migration_store::{WalletMigrationCutover, WalletMigrationRevisions, WalletMigrationStore};
pub use store::{
    CredentialRecordStore, FlowSnapshotStore, OpenId4VciIssuanceCommitResult,
    OpenId4VciIssuanceCommitStore, PreparedZkPresentationCopyStore, PresentationCopyClaimPolicy,
    PresentationCopyStore, QtspDecisionStore, TransactionLogStore, VersionedEncryptedRecord,
    VersionedFlowSnapshot, VersionedOpenId4VciNotificationOutboxEntry,
    VersionedWalletLifecycleRecord, WalletLifecycleStore,
};
#[cfg(feature = "zk")]
pub use zk_artifact_store::{ZkArtifactReader, ZkArtifactStore};

mod policy;
pub use policy::{CredentialReuseStore, FlowExecutionStore, TransactionHistoryStore};
