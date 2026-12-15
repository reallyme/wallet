// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compose offer errors from the canonical Protobuf classification and reason.

use reallyme_wallet_consent::ConsentErrorReason;
use reallyme_wallet_flows::{FlowError, FlowErrorReason};
use reallyme_wallet_lifecycle::LifecycleError;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_runtime::RuntimeErrorReason;
use reallyme_wallet_storage::StorageError;
use thiserror::Error;

use crate::map_error_reason::{
    consent_error_to_proto, flow_error_to_proto, lifecycle_error_to_proto, runtime_error_to_proto,
    storage_error_to_proto, wallet_error_envelope_from_error,
};
use pb::{AcceptCredentialOfferFailureReason as Failure, WalletErrorReason as Wallet};

/// Result returned by a credential offer provider or runtime step.
pub type CredentialOfferResult<T> = Result<T, CredentialOfferError>;

/// A canonical Wallet offer classification and its fixed component detail.
#[derive(Debug, Error)]
#[error("credential offer execution failed: {classification:?}")]
pub struct CredentialOfferError {
    classification: Failure,
    wallet: pb::WalletError,
}

impl CredentialOfferError {
    /// Read the stable Protobuf classification.
    #[must_use]
    pub const fn classification(&self) -> Failure {
        self.classification
    }

    /// The host could not supply a required capability.
    #[must_use]
    pub fn capability_unavailable() -> Self {
        Self {
            classification: Failure::CapabilityUnavailable,
            wallet: runtime_error_to_proto(RuntimeErrorReason::ProviderCapabilityUnsupported),
        }
    }

    /// The interaction stopped before any issuer effect was reserved.
    #[must_use]
    pub fn cancelled() -> Self {
        Self {
            classification: Failure::Cancelled,
            wallet: pb::WalletError::default().with_reason(Wallet::PolicyDenied),
        }
    }

    /// The current caller or holder grant did not authorize the operation.
    #[must_use]
    pub fn authorization_denied() -> Self {
        Self::operation_failed(consent_error_to_proto(ConsentErrorReason::PolicyDenied))
    }

    /// Issuer delivery may have occurred and requires recovery of the original attempt.
    #[must_use]
    pub fn uncertain() -> Self {
        FlowError::new(FlowErrorReason::CredentialSubmissionUncertain).into()
    }

    pub(super) fn invalid_binding() -> Self {
        Self::operation_failed(runtime_error_to_proto(RuntimeErrorReason::InvalidRequest))
    }

    pub(super) fn readback_mismatch() -> Self {
        FlowError::new(FlowErrorReason::InvalidCredentialReceipt).into()
    }

    pub(super) fn unsupported_profile() -> Self {
        Self {
            classification: Failure::UnsupportedProfile,
            wallet: pb::WalletError::default().with_reason(Wallet::UnsupportedFormat),
        }
    }

    pub(super) fn user_rejected() -> Self {
        Self {
            classification: Failure::UserRejected,
            wallet: consent_error_to_proto(ConsentErrorReason::UserRejected),
        }
    }

    fn operation_failed(wallet: pb::WalletError) -> Self {
        Self {
            classification: Failure::OperationFailed,
            wallet,
        }
    }

    pub(super) fn into_proto(self) -> (Failure, pb::WalletErrorEnvelope) {
        (
            self.classification,
            wallet_error_envelope_from_error(self.wallet, None),
        )
    }
}

impl From<FlowError> for CredentialOfferError {
    fn from(error: FlowError) -> Self {
        Self::operation_failed(flow_error_to_proto(error.reason))
    }
}

impl From<StorageError> for CredentialOfferError {
    fn from(error: StorageError) -> Self {
        Self::operation_failed(storage_error_to_proto(error.reason))
    }
}

impl From<LifecycleError> for CredentialOfferError {
    fn from(error: LifecycleError) -> Self {
        Self::operation_failed(lifecycle_error_to_proto(error.reason))
    }
}
