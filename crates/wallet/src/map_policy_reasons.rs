// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Canonical reasons for durable history, reuse, and authorization boundaries.

use super::{map_storage_detail_reason, pb, wallet_error, WalletErrorReason};
use reallyme_wallet_consent::{
    RegistrationAuthorizationFailureReason, RegistrationCertificatePathError,
};
use reallyme_wallet_inventory::{ReuseError, ReuseErrorReason};
use reallyme_wallet_lifecycle::WalletExecutionErrorReason;
use reallyme_wallet_log::{HistoryError, HistoryErrorReason};
use reallyme_wallet_types::CredentialMutationErrorReason;

/// Preserve the domain reason in its shared protobuf contract.
#[must_use]
pub const fn map_history_detail_reason(reason: HistoryErrorReason) -> pb::HistoryErrorReason {
    match reason {
        HistoryErrorReason::InvalidRecord => {
            pb::HistoryErrorReason::HISTORY_ERROR_REASON_INVALID_RECORD
        }
        HistoryErrorReason::InvalidChain => {
            pb::HistoryErrorReason::HISTORY_ERROR_REASON_INVALID_CHAIN
        }
        HistoryErrorReason::InvalidCursor => {
            pb::HistoryErrorReason::HISTORY_ERROR_REASON_INVALID_CURSOR
        }
        HistoryErrorReason::Storage => pb::HistoryErrorReason::HISTORY_ERROR_REASON_STORAGE,
    }
}

/// Preserve nested storage details rather than inventing another SDK error.
#[must_use]
pub fn history_error_to_proto(error: HistoryError) -> pb::WalletError {
    let failure = pb::HistoryFailure {
        reason: map_history_detail_reason(error.reason).into(),
        storage_reason: error
            .storage_reason
            .map(map_storage_detail_reason)
            .unwrap_or(pb::StorageErrorReason::STORAGE_ERROR_REASON_UNSPECIFIED)
            .into(),
    };
    wallet_error(
        WalletErrorReason::WALLET_ERROR_REASON_LOG_APPEND_REJECTED,
        failure.into(),
    )
}

/// Preserve the domain reason in its shared protobuf contract.
#[must_use]
pub const fn map_reuse_detail_reason(reason: ReuseErrorReason) -> pb::ReuseErrorReason {
    match reason {
        ReuseErrorReason::InvalidState => pb::ReuseErrorReason::REUSE_ERROR_REASON_INVALID_STATE,
        ReuseErrorReason::Exhausted => pb::ReuseErrorReason::REUSE_ERROR_REASON_EXHAUSTED,
        ReuseErrorReason::AlreadyCommitted => {
            pb::ReuseErrorReason::REUSE_ERROR_REASON_ALREADY_COMMITTED
        }
        ReuseErrorReason::IntentConflict => {
            pb::ReuseErrorReason::REUSE_ERROR_REASON_INTENT_CONFLICT
        }
        ReuseErrorReason::ClaimCapacity => pb::ReuseErrorReason::REUSE_ERROR_REASON_CLAIM_CAPACITY,
        ReuseErrorReason::TimeRollback => pb::ReuseErrorReason::REUSE_ERROR_REASON_TIME_ROLLBACK,
        ReuseErrorReason::Storage => pb::ReuseErrorReason::REUSE_ERROR_REASON_STORAGE,
    }
}

/// Preserve nested storage details rather than inventing another SDK error.
#[must_use]
pub fn reuse_error_to_proto(error: ReuseError) -> pb::WalletError {
    let failure = pb::ReuseFailure {
        reason: map_reuse_detail_reason(error.reason).into(),
        storage_reason: error
            .storage_reason
            .map(map_storage_detail_reason)
            .unwrap_or(pb::StorageErrorReason::STORAGE_ERROR_REASON_UNSPECIFIED)
            .into(),
    };
    wallet_error(
        WalletErrorReason::WALLET_ERROR_REASON_INVALID_STATE,
        failure.into(),
    )
}

/// Preserve the domain reason in its shared protobuf contract.
#[must_use]
pub const fn map_wallet_execution_detail_reason(
    reason: WalletExecutionErrorReason,
) -> pb::WalletExecutionErrorReason {
    match reason {
        WalletExecutionErrorReason::InvalidBinding => {
            pb::WalletExecutionErrorReason::WALLET_EXECUTION_ERROR_REASON_INVALID_BINDING
        }
        WalletExecutionErrorReason::StaleAuthority => {
            pb::WalletExecutionErrorReason::WALLET_EXECUTION_ERROR_REASON_STALE_AUTHORITY
        }
        WalletExecutionErrorReason::Replay => {
            pb::WalletExecutionErrorReason::WALLET_EXECUTION_ERROR_REASON_REPLAY
        }
        WalletExecutionErrorReason::Unavailable => {
            pb::WalletExecutionErrorReason::WALLET_EXECUTION_ERROR_REASON_UNAVAILABLE
        }
    }
}

/// Build a schema-defined failure without private input or provider text.
#[must_use]
pub fn wallet_execution_error_to_proto(reason: WalletExecutionErrorReason) -> pb::WalletError {
    wallet_error(
        WalletErrorReason::WALLET_ERROR_REASON_POLICY_DENIED,
        pb::wallet_error::Detail::WalletExecution(
            map_wallet_execution_detail_reason(reason).into(),
        ),
    )
}

/// Preserve the domain reason in its shared protobuf contract.
#[must_use]
pub const fn map_credential_mutation_detail_reason(
    reason: CredentialMutationErrorReason,
) -> pb::CredentialMutationErrorReason {
    match reason {
        CredentialMutationErrorReason::StatusSourceRollback => pb::CredentialMutationErrorReason::CREDENTIAL_MUTATION_ERROR_REASON_STATUS_SOURCE_ROLLBACK,
        CredentialMutationErrorReason::InvalidStatusTransition => pb::CredentialMutationErrorReason::CREDENTIAL_MUTATION_ERROR_REASON_INVALID_STATUS_TRANSITION,
        CredentialMutationErrorReason::ConflictingStatusObservation => pb::CredentialMutationErrorReason::CREDENTIAL_MUTATION_ERROR_REASON_CONFLICTING_STATUS_OBSERVATION,
        CredentialMutationErrorReason::FutureStatusSource => pb::CredentialMutationErrorReason::CREDENTIAL_MUTATION_ERROR_REASON_FUTURE_STATUS_SOURCE,
    }
}

/// Build a schema-defined failure without private input or provider text.
#[must_use]
pub fn credential_mutation_error_to_proto(
    reason: CredentialMutationErrorReason,
) -> pb::WalletError {
    wallet_error(
        WalletErrorReason::WALLET_ERROR_REASON_POLICY_DENIED,
        pb::wallet_error::Detail::CredentialMutation(
            map_credential_mutation_detail_reason(reason).into(),
        ),
    )
}

/// Preserve the domain reason in its shared protobuf contract.
#[must_use]
pub const fn map_registration_authorization_detail_reason(
    reason: RegistrationAuthorizationFailureReason,
) -> pb::RegistrationAuthorizationFailureReason {
    match reason {
        RegistrationAuthorizationFailureReason::InvalidProof => pb::RegistrationAuthorizationFailureReason::REGISTRATION_AUTHORIZATION_FAILURE_REASON_INVALID_PROOF,
        RegistrationAuthorizationFailureReason::UntrustedAuthority => pb::RegistrationAuthorizationFailureReason::REGISTRATION_AUTHORIZATION_FAILURE_REASON_UNTRUSTED_AUTHORITY,
        RegistrationAuthorizationFailureReason::InvalidStatus => pb::RegistrationAuthorizationFailureReason::REGISTRATION_AUTHORIZATION_FAILURE_REASON_INVALID_STATUS,
        RegistrationAuthorizationFailureReason::EvidenceUnavailable => pb::RegistrationAuthorizationFailureReason::REGISTRATION_AUTHORIZATION_FAILURE_REASON_EVIDENCE_UNAVAILABLE,
        RegistrationAuthorizationFailureReason::RequesterMismatch => pb::RegistrationAuthorizationFailureReason::REGISTRATION_AUTHORIZATION_FAILURE_REASON_REQUESTER_MISMATCH,
    }
}

/// Build a schema-defined failure without private input or provider text.
#[must_use]
pub fn registration_authorization_error_to_proto(
    reason: RegistrationAuthorizationFailureReason,
) -> pb::WalletError {
    wallet_error(
        WalletErrorReason::WALLET_ERROR_REASON_POLICY_DENIED,
        pb::wallet_error::Detail::RegistrationAuthorization(
            map_registration_authorization_detail_reason(reason).into(),
        ),
    )
}

/// Preserve the domain reason in its shared protobuf contract.
#[must_use]
pub const fn map_registration_certificate_path_detail_reason(
    reason: RegistrationCertificatePathError,
) -> pb::RegistrationCertificatePathErrorReason {
    match reason {
        RegistrationCertificatePathError::UntrustedPath => pb::RegistrationCertificatePathErrorReason::REGISTRATION_CERTIFICATE_PATH_ERROR_REASON_UNTRUSTED_PATH,
        RegistrationCertificatePathError::InvalidPath => pb::RegistrationCertificatePathErrorReason::REGISTRATION_CERTIFICATE_PATH_ERROR_REASON_INVALID_PATH,
        RegistrationCertificatePathError::Revoked => pb::RegistrationCertificatePathErrorReason::REGISTRATION_CERTIFICATE_PATH_ERROR_REASON_REVOKED,
    }
}

/// Build a schema-defined failure without private input or provider text.
#[must_use]
pub fn registration_certificate_path_error_to_proto(
    reason: RegistrationCertificatePathError,
) -> pb::WalletError {
    wallet_error(
        WalletErrorReason::WALLET_ERROR_REASON_POLICY_DENIED,
        pb::wallet_error::Detail::RegistrationCertificatePath(
            map_registration_certificate_path_detail_reason(reason).into(),
        ),
    )
}
