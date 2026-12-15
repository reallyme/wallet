// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Transport-neutral protobuf operation runtime for wallet SDK adapters.
//!
//! This crate owns generated-protobuf request handling. Native HTTP adapters
//! live in the sibling `reallyme-wallet-http` crate, while product-facing
//! Swift, Kotlin, Android, TypeScript, FFI, JNI, and WASM layers remain owned
//! by `reallyme/identity`.

mod activity_cursor;
mod apply_lifecycle_event;
mod authorize_audit_record;
mod backend;
mod consent_grants;
mod encode_operation_replay;
mod error;
mod execute_audited_deletion;
mod execute_credential_offer;
mod execute_operation;
mod execute_wallet_notification;
mod execute_wallet_rights;
mod handle;
#[cfg(test)]
mod handle_tests;
mod import_credential;
mod inventory_list_cursor;
mod list_credential_inventory;
mod prepare_inventory_list;
mod read_consent_receipt;
mod read_wallet_activity;
mod require_active_credential;
mod take_proto_text;
mod validate_replay;

pub use activity_cursor::WalletActivityCursorKey;
pub use backend::{
    FlowSnapshotWriteResult, VersionedCredentialRecord, VersionedFlowSnapshot,
    VersionedWalletLifecycleRecord, WalletRuntimeBackend,
};
pub use consent_grants::{
    execute_create_wallet_consent_grant_v1, execute_list_wallet_consent_grants_v1,
    execute_withdraw_wallet_consent_grant_v1, with_active_wallet_consent_grant,
};
pub use error::{
    map_runtime_detail_reason, map_runtime_error_reason, runtime_error_envelope,
    runtime_error_to_proto, wallet_error_envelope, RuntimeError, RuntimeErrorReason, RuntimeResult,
};
pub use execute_audited_deletion::execute_audited_deletion;
pub use execute_credential_offer::WalletCredentialOfferExecutor;
pub use execute_operation::WalletOperationExecutor;
pub use execute_wallet_notification::{
    deliver_wallet_notification, execute_wallet_notification_v1,
};
pub use execute_wallet_rights::execute_wallet_rights_v1;
pub use handle::WalletCoreRuntime;
pub use import_credential::CredentialImportVerifier;
pub use inventory_list_cursor::CredentialInventoryCursorKey;
pub use list_credential_inventory::{
    encode_inventory_list_outcome, CredentialInventoryAuthorization, CredentialInventoryListError,
    CredentialInventoryListErrorReason, CredentialInventoryListProvider,
};
pub use prepare_inventory_list::{CredentialInventoryListPlan, PendingCredentialInventoryPage};
pub use read_consent_receipt::{execute_get_consent_receipt_v1, execute_verify_consent_receipt_v1};
pub use read_wallet_activity::{
    encode_wallet_activity_outcome, ActivityResult, WalletActivityError, WalletActivityReadPlan,
};
pub use reallyme_wallet_storage::{
    CredentialInventoryListPage, CredentialInventoryListRow, OperationIdempotencyKey,
    OperationReplayDecision, OperationRequestDigest, OperationReservation,
    PresentationCopyClaimPolicy, OPERATION_IDEMPOTENCY_KEY_LENGTH,
};
pub use reallyme_wallet_types::RecordRevision;
