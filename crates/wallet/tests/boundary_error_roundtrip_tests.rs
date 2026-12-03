// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Injected-boundary failures survive the public protobuf envelope losslessly.

#![cfg(feature = "native")]
#![allow(clippy::expect_used)]

use buffa::Message;
use reallyme_wallet::{
    attestation::AttestationErrorReason,
    consent::{
        ConsentErrorReason, RegistrationAuthorizationFailureReason,
        RegistrationCertificatePathError,
    },
    inventory::{ReuseError, ReuseErrorReason},
    lifecycle::WalletExecutionErrorReason,
    log::{HistoryError, HistoryErrorReason},
    map_error_reason::{
        attestation_error_to_proto, consent_capture_store_error_to_proto, consent_error_to_proto,
        credential_mutation_error_to_proto, history_error_to_proto,
        provider_contract_error_to_proto, provider_host_capability_error_to_proto,
        provider_transport_error_to_proto, registration_authorization_error_to_proto,
        registration_certificate_path_error_to_proto, reuse_error_to_proto,
        wallet_execution_error_to_proto,
    },
    proto::generated::proto::reallyme::wallet::v1 as pb,
    provider::{
        ProviderContractErrorReason, ProviderHostCapabilityErrorReason,
        ProviderTransportErrorReason,
    },
    storage::{ConsentCaptureStoreErrorReason, StorageErrorReason},
    types::CredentialMutationErrorReason,
};

fn roundtrip(error: pb::WalletError) -> pb::WalletError {
    let encoded = error.encode_to_vec();
    let decoded = pb::WalletError::decode(&mut encoded.as_slice()).expect("bounded error fixture");
    assert_eq!(decoded, error);
    decoded
}

#[test]
fn provider_failure_details_are_distinct_and_survive_the_wire() {
    let reasons = [
        ProviderContractErrorReason::UnsupportedContractVersion,
        ProviderContractErrorReason::InvocationModeMismatch,
        ProviderContractErrorReason::CapabilityMissing,
        ProviderContractErrorReason::CapabilityDuplicate,
        ProviderContractErrorReason::CapabilityUnknown,
        ProviderContractErrorReason::ResponseLimitInvalid,
        ProviderContractErrorReason::ExecutorIdInvalid,
        ProviderContractErrorReason::RequestIdExhausted,
        ProviderContractErrorReason::RequestMissing,
        ProviderContractErrorReason::ResponseVersionMismatch,
        ProviderContractErrorReason::ResponseExecutorMismatch,
        ProviderContractErrorReason::ResponseRequestMismatch,
        ProviderContractErrorReason::ResponseOutcomeMissing,
        ProviderContractErrorReason::ResponseResultMissing,
        ProviderContractErrorReason::ResponseResultMismatch,
        ProviderContractErrorReason::ResponseErrorUnknown,
    ];
    let mut encoded_reasons = std::collections::BTreeSet::new();
    for reason in reasons {
        let error = roundtrip(provider_contract_error_to_proto(reason));
        assert!(
            matches!(error.detail.as_ref(), Some(pb::wallet_error::Detail::ProviderContract(value)) if value.as_known().is_some())
        );
        assert!(encoded_reasons.insert(error.encode_to_vec()));
    }
    for reason in [
        ProviderTransportErrorReason::Unavailable,
        ProviderTransportErrorReason::Rejected,
        ProviderTransportErrorReason::ResponseTooLarge,
    ] {
        let error = roundtrip(provider_transport_error_to_proto(reason));
        assert!(
            matches!(error.detail.as_ref(), Some(pb::wallet_error::Detail::ProviderTransport(value)) if value.as_known().is_some())
        );
    }
    for reason in [
        ProviderHostCapabilityErrorReason::Unavailable,
        ProviderHostCapabilityErrorReason::Rejected,
    ] {
        let error = roundtrip(provider_host_capability_error_to_proto(reason));
        assert!(
            matches!(error.detail.as_ref(), Some(pb::wallet_error::Detail::ProviderHostCapability(value)) if value.as_known().is_some())
        );
    }
    for reason in [
        ConsentCaptureStoreErrorReason::AlreadyClaimed,
        ConsentCaptureStoreErrorReason::Unavailable,
        ConsentCaptureStoreErrorReason::ReceiptUnsupported,
    ] {
        let error = roundtrip(consent_capture_store_error_to_proto(reason));
        assert!(
            matches!(error.detail.as_ref(), Some(pb::wallet_error::Detail::ConsentCaptureStore(value)) if value.as_known().is_some())
        );
    }
}

#[test]
fn recovery_details_retain_the_underlying_storage_failure() {
    let error = roundtrip(history_error_to_proto(HistoryError {
        reason: HistoryErrorReason::Storage,
        storage_reason: Some(StorageErrorReason::InvalidReservation),
    }));
    assert!(
        matches!(error.detail.as_ref(), Some(pb::wallet_error::Detail::History(detail))
        if detail.reason.as_known() == Some(pb::HistoryErrorReason::HISTORY_ERROR_REASON_STORAGE)
        && detail.storage_reason.as_known() == Some(pb::StorageErrorReason::STORAGE_ERROR_REASON_INVALID_RESERVATION))
    );
    let error = roundtrip(reuse_error_to_proto(ReuseError {
        reason: ReuseErrorReason::Storage,
        storage_reason: Some(StorageErrorReason::ReadRejected),
    }));
    assert!(
        matches!(error.detail.as_ref(), Some(pb::wallet_error::Detail::Reuse(detail))
        if detail.reason.as_known() == Some(pb::ReuseErrorReason::REUSE_ERROR_REASON_STORAGE)
        && detail.storage_reason.as_known() == Some(pb::StorageErrorReason::STORAGE_ERROR_REASON_READ_REJECTED))
    );
}

#[test]
fn authorization_boundaries_retain_precise_rejection_reasons() {
    let cases = [
        wallet_execution_error_to_proto(WalletExecutionErrorReason::StaleAuthority),
        credential_mutation_error_to_proto(CredentialMutationErrorReason::StatusSourceRollback),
        registration_authorization_error_to_proto(
            RegistrationAuthorizationFailureReason::RequesterMismatch,
        ),
        registration_certificate_path_error_to_proto(RegistrationCertificatePathError::Revoked),
        consent_error_to_proto(ConsentErrorReason::ScopeTooLarge),
        consent_error_to_proto(ConsentErrorReason::RequestBindingMismatch),
        attestation_error_to_proto(AttestationErrorReason::AttestationChallengeStale),
        attestation_error_to_proto(AttestationErrorReason::ProviderBindingMismatch),
        attestation_error_to_proto(AttestationErrorReason::KeyContinuityMismatch),
        attestation_error_to_proto(AttestationErrorReason::AttestationSignatureInvalid),
    ];
    let mut encodings = std::collections::BTreeSet::new();
    for error in cases {
        let error = roundtrip(error);
        assert!(error.detail.is_some());
        assert!(encodings.insert(error.encode_to_vec()));
    }
}
