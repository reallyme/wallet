// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Storage traits for platform-provided encrypted wallet stores.
mod attestation_revocation;
mod consent_capture;
mod consent_grant;
mod credential_audit;
mod credential_dispatch;
mod credential_import;
mod credential_inventory;
mod credential_offer;
mod credential_successor_store;
mod error;
mod journal;
mod list_credential_inventory;
mod migration_store;
mod notification_inbox;
mod policy;
mod portable_did_assertion_key;
mod portable_did_assertion_key_import_lease;
mod presentation_reconciliation;
mod read_consent_receipt;
pub mod rights_journal;
mod store;
#[cfg(feature = "zk")]
mod zk_artifact_store;
pub use attestation_revocation::{
    WalletAttestationRevocationStore, WalletAttestationRevocationTransaction,
};
pub use consent_capture::{
    ConsentCaptureStore, ConsentCaptureStoreError, ConsentCaptureStoreErrorReason, ConsentClaim,
};
pub use consent_grant::{
    WalletConsentGrantAccess, WalletConsentGrantAuthorization, WalletConsentGrantError,
    WalletConsentGrantResult, WalletConsentGrantStoragePage, WalletConsentGrantStore,
    WalletConsentGrantTransaction,
};
pub use credential_audit::{
    credential_audit_id, CredentialAuditPurpose, WalletCredentialDeletionStore,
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
pub use credential_offer::{
    CommittedCredentialOffer, CredentialOfferAttempt, CredentialOfferAttemptState,
    CredentialOfferStore,
};
pub use credential_successor_store::{
    WalletCredentialRefreshStore, WalletCredentialRefreshTransaction, WalletCredentialRefreshWrite,
    WalletCredentialRenewalStore, WalletCredentialRenewalTransaction, WalletCredentialRenewalWrite,
};
pub use error::{StorageError, StorageErrorReason, StorageResult};
pub use journal::{
    OperationIdempotencyKey, OperationJournal, OperationReplayDecision, OperationRequestDigest,
    OperationReservation, OPERATION_IDEMPOTENCY_KEY_LENGTH,
};
pub use list_credential_inventory::{
    CredentialInventoryListPage, CredentialInventoryListRow, CredentialInventoryPageQuery,
    CredentialInventoryPageStore,
};
pub use migration_store::{WalletMigrationCutover, WalletMigrationRevisions, WalletMigrationStore};
pub use notification_inbox::{
    WalletNotificationAccess, WalletNotificationAuthority, WalletNotificationError,
    WalletNotificationResult, WalletNotificationStore, WalletNotificationTransaction,
};
pub use policy::{CredentialReuseStore, FlowExecutionStore, TransactionHistoryStore};
pub use portable_did_assertion_key::{
    seal_portable_did_assertion_key, with_opened_portable_did_assertion_key,
    CommittedPortableDidAssertionKeyImport, PortableDidAssertionKeyImport,
    WalletPortableDidAssertionKeyProtector, WalletPortableDidAssertionKeyStore,
};
pub use portable_did_assertion_key_import_lease::{
    PortableDidAssertionKeyImportAuthorityScope, PortableDidAssertionKeyImportCommitVeto,
    PortableDidAssertionKeyImportLease, WalletPortableDidAssertionKeyImportAuthorityGuard,
    WalletPortableDidAssertionKeyImportCommitClock,
};
pub use presentation_reconciliation::{
    encode_presentation_reconciliation, presentation_audit_id, PresentationCompletionStore,
    PresentationReconciliation, PresentationReconciliationJournal,
};
pub use read_consent_receipt::{
    AuthenticatedConsentReceipt, ConsentReceiptReadError, ConsentReceiptReadErrorReason,
    ConsentReceiptReadResult, WalletConsentReceiptReadStore, WalletConsentReceiptReadTransaction,
};
pub use store::{
    CredentialRecordStore, FlowSnapshotStore, OpenId4VciIssuanceCommitResult,
    OpenId4VciIssuanceCommitStore, PreparedZkPresentationCopyStore, PresentationCopyClaimPolicy,
    PresentationCopyStore, QtspDecisionStore, TransactionLogStore, VersionedEncryptedRecord,
    VersionedFlowSnapshot, VersionedOpenId4VciNotificationOutboxEntry,
    VersionedWalletLifecycleRecord, WalletLifecycleStore,
};
#[cfg(feature = "zk")]
pub use zk_artifact_store::{ZkArtifactReader, ZkArtifactStore};
