// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Preserve canonical failure reasons at injected provider and storage boundaries.

use super::{pb, wallet_error, WalletErrorReason};
use reallyme_wallet_provider::{
    ProviderContractErrorReason, ProviderHostCapabilityErrorReason, ProviderTransportErrorReason,
};
use reallyme_wallet_storage::ConsentCaptureStoreErrorReason;

/// Map the exact injected-boundary reason to its schema-defined value.
#[must_use]
pub const fn map_provider_contract_detail_reason(
    reason: ProviderContractErrorReason,
) -> pb::ProviderContractErrorReason {
    match reason {
        ProviderContractErrorReason::UnsupportedContractVersion => pb::ProviderContractErrorReason::PROVIDER_CONTRACT_ERROR_REASON_UNSUPPORTED_CONTRACT_VERSION,
        ProviderContractErrorReason::InvocationModeMismatch => pb::ProviderContractErrorReason::PROVIDER_CONTRACT_ERROR_REASON_INVOCATION_MODE_MISMATCH,
        ProviderContractErrorReason::CapabilityMissing => pb::ProviderContractErrorReason::PROVIDER_CONTRACT_ERROR_REASON_CAPABILITY_MISSING,
        ProviderContractErrorReason::CapabilityDuplicate => pb::ProviderContractErrorReason::PROVIDER_CONTRACT_ERROR_REASON_CAPABILITY_DUPLICATE,
        ProviderContractErrorReason::CapabilityUnknown => pb::ProviderContractErrorReason::PROVIDER_CONTRACT_ERROR_REASON_CAPABILITY_UNKNOWN,
        ProviderContractErrorReason::ResponseLimitInvalid => pb::ProviderContractErrorReason::PROVIDER_CONTRACT_ERROR_REASON_RESPONSE_LIMIT_INVALID,
        ProviderContractErrorReason::ExecutorIdInvalid => pb::ProviderContractErrorReason::PROVIDER_CONTRACT_ERROR_REASON_EXECUTOR_ID_INVALID,
        ProviderContractErrorReason::RequestIdExhausted => pb::ProviderContractErrorReason::PROVIDER_CONTRACT_ERROR_REASON_REQUEST_ID_EXHAUSTED,
        ProviderContractErrorReason::RequestMissing => pb::ProviderContractErrorReason::PROVIDER_CONTRACT_ERROR_REASON_REQUEST_MISSING,
        ProviderContractErrorReason::ResponseVersionMismatch => pb::ProviderContractErrorReason::PROVIDER_CONTRACT_ERROR_REASON_RESPONSE_VERSION_MISMATCH,
        ProviderContractErrorReason::ResponseExecutorMismatch => pb::ProviderContractErrorReason::PROVIDER_CONTRACT_ERROR_REASON_RESPONSE_EXECUTOR_MISMATCH,
        ProviderContractErrorReason::ResponseRequestMismatch => pb::ProviderContractErrorReason::PROVIDER_CONTRACT_ERROR_REASON_RESPONSE_REQUEST_MISMATCH,
        ProviderContractErrorReason::ResponseOutcomeMissing => pb::ProviderContractErrorReason::PROVIDER_CONTRACT_ERROR_REASON_RESPONSE_OUTCOME_MISSING,
        ProviderContractErrorReason::ResponseResultMissing => pb::ProviderContractErrorReason::PROVIDER_CONTRACT_ERROR_REASON_RESPONSE_RESULT_MISSING,
        ProviderContractErrorReason::ResponseResultMismatch => pb::ProviderContractErrorReason::PROVIDER_CONTRACT_ERROR_REASON_RESPONSE_RESULT_MISMATCH,
        ProviderContractErrorReason::ResponseErrorUnknown => pb::ProviderContractErrorReason::PROVIDER_CONTRACT_ERROR_REASON_RESPONSE_ERROR_UNKNOWN,
        ProviderContractErrorReason::InventoryRequestInvalid => pb::ProviderContractErrorReason::PROVIDER_CONTRACT_ERROR_REASON_INVENTORY_REQUEST_INVALID,
        ProviderContractErrorReason::InventoryExecutorStateInvalid => pb::ProviderContractErrorReason::PROVIDER_CONTRACT_ERROR_REASON_INVENTORY_EXECUTOR_STATE_INVALID,
        ProviderContractErrorReason::InventoryTurnCodecRejected => pb::ProviderContractErrorReason::PROVIDER_CONTRACT_ERROR_REASON_INVENTORY_TURN_CODEC_REJECTED,
        ProviderContractErrorReason::ActivityRequestInvalid => pb::ProviderContractErrorReason::PROVIDER_CONTRACT_ERROR_REASON_ACTIVITY_REQUEST_INVALID,
        ProviderContractErrorReason::ActivityExecutorStateInvalid => pb::ProviderContractErrorReason::PROVIDER_CONTRACT_ERROR_REASON_ACTIVITY_EXECUTOR_STATE_INVALID,
        ProviderContractErrorReason::ActivityTurnCodecRejected => pb::ProviderContractErrorReason::PROVIDER_CONTRACT_ERROR_REASON_ACTIVITY_TURN_CODEC_REJECTED,
    }
}

/// Build a canonical failure without provider exception text.
#[must_use]
pub fn provider_contract_error_to_proto(reason: ProviderContractErrorReason) -> pb::WalletError {
    wallet_error(
        WalletErrorReason::WALLET_ERROR_REASON_BACKEND_UNAVAILABLE,
        pb::wallet_error::Detail::ProviderContract(
            map_provider_contract_detail_reason(reason).into(),
        ),
    )
}

/// Map the exact injected-boundary reason to its schema-defined value.
#[must_use]
pub const fn map_provider_transport_detail_reason(
    reason: ProviderTransportErrorReason,
) -> pb::ProviderTransportErrorReason {
    match reason {
        ProviderTransportErrorReason::Unavailable => {
            pb::ProviderTransportErrorReason::PROVIDER_TRANSPORT_ERROR_REASON_UNAVAILABLE
        }
        ProviderTransportErrorReason::Rejected => {
            pb::ProviderTransportErrorReason::PROVIDER_TRANSPORT_ERROR_REASON_REJECTED
        }
        ProviderTransportErrorReason::ResponseTooLarge => {
            pb::ProviderTransportErrorReason::PROVIDER_TRANSPORT_ERROR_REASON_RESPONSE_TOO_LARGE
        }
    }
}

/// Build a canonical failure without provider exception text.
#[must_use]
pub fn provider_transport_error_to_proto(reason: ProviderTransportErrorReason) -> pb::WalletError {
    wallet_error(
        WalletErrorReason::WALLET_ERROR_REASON_BACKEND_UNAVAILABLE,
        pb::wallet_error::Detail::ProviderTransport(
            map_provider_transport_detail_reason(reason).into(),
        ),
    )
}

/// Map the exact injected-boundary reason to its schema-defined value.
#[must_use]
pub const fn map_provider_host_capability_detail_reason(
    reason: ProviderHostCapabilityErrorReason,
) -> pb::ProviderHostCapabilityErrorReason {
    match reason {
        ProviderHostCapabilityErrorReason::Unavailable => {
            pb::ProviderHostCapabilityErrorReason::PROVIDER_HOST_CAPABILITY_ERROR_REASON_UNAVAILABLE
        }
        ProviderHostCapabilityErrorReason::Rejected => {
            pb::ProviderHostCapabilityErrorReason::PROVIDER_HOST_CAPABILITY_ERROR_REASON_REJECTED
        }
    }
}

/// Build a canonical failure without provider exception text.
#[must_use]
pub fn provider_host_capability_error_to_proto(
    reason: ProviderHostCapabilityErrorReason,
) -> pb::WalletError {
    wallet_error(
        WalletErrorReason::WALLET_ERROR_REASON_BACKEND_UNAVAILABLE,
        pb::wallet_error::Detail::ProviderHostCapability(
            map_provider_host_capability_detail_reason(reason).into(),
        ),
    )
}

/// Map the exact injected-boundary reason to its schema-defined value.
#[must_use]
pub const fn map_consent_capture_store_detail_reason(
    reason: ConsentCaptureStoreErrorReason,
) -> pb::ConsentCaptureStoreErrorReason {
    match reason {
        ConsentCaptureStoreErrorReason::AlreadyClaimed => pb::ConsentCaptureStoreErrorReason::CONSENT_CAPTURE_STORE_ERROR_REASON_ALREADY_CLAIMED,
        ConsentCaptureStoreErrorReason::Unavailable => pb::ConsentCaptureStoreErrorReason::CONSENT_CAPTURE_STORE_ERROR_REASON_UNAVAILABLE,
        ConsentCaptureStoreErrorReason::ReceiptUnsupported => pb::ConsentCaptureStoreErrorReason::CONSENT_CAPTURE_STORE_ERROR_REASON_RECEIPT_UNSUPPORTED,
    }
}

/// Build a canonical failure without provider exception text.
#[must_use]
pub fn consent_capture_store_error_to_proto(
    reason: ConsentCaptureStoreErrorReason,
) -> pb::WalletError {
    wallet_error(
        WalletErrorReason::WALLET_ERROR_REASON_BACKEND_UNAVAILABLE,
        pb::wallet_error::Detail::ConsentCaptureStore(
            map_consent_capture_store_detail_reason(reason).into(),
        ),
    )
}
