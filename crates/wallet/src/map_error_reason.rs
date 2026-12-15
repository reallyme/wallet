// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Map wallet-owned Rust error reasons to the generated public protobuf enum.
//!
//! The member crates keep detailed, strongly typed internal reasons for local
//! control flow. This facade provides the stable category mapping used by
//! runtime adapters, downstream SDK composition, conformance, and audit
//! surfaces.

use buffa::{EnumValue, Enumeration, MessageField};
use reallyme_ssi_proto::generated::proto::reallyme::identity::common::v1::{
    IdentityStackError, IdentityStackErrorDomain,
};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1::{
    self as pb, WalletErrorReason,
};
use reallyme_wallet_proto_codec::convert::ConvertErrorReason;

const WALLET_DOMAIN: IdentityStackErrorDomain =
    IdentityStackErrorDomain::IDENTITY_STACK_ERROR_DOMAIN_WALLET;

fn wallet_error(reason: WalletErrorReason, detail: pb::wallet_error::Detail) -> pb::WalletError {
    pb::WalletError {
        reason: reason.into(),
        detail: Some(detail),
    }
}

/// Convert a raw protobuf enum discriminant into a known wallet reason.
pub fn error_reason_from_i32(value: i32) -> Result<WalletErrorReason, ConvertErrorReason> {
    WalletErrorReason::from_i32(value).ok_or(ConvertErrorReason::InvalidEnumValue)
}

/// Convert a generated enum wrapper into a known wallet reason.
pub fn error_reason_from_enum_value(
    value: EnumValue<WalletErrorReason>,
) -> Result<WalletErrorReason, ConvertErrorReason> {
    value.as_known().ok_or(ConvertErrorReason::InvalidEnumValue)
}

/// Return the stable unsigned reason code carried by stack error envelopes.
#[must_use]
pub fn error_reason_code(reason: WalletErrorReason) -> u32 {
    match u32::try_from(reason.to_i32()) {
        Ok(code) => code,
        Err(_) => WalletErrorReason::WALLET_ERROR_REASON_UNSPECIFIED
            .to_i32()
            .unsigned_abs(),
    }
}

/// Build the shared ReallyMe stack envelope for a wallet-owned reason.
///
/// The caller owns correlation-id policy and must pass only non-PII opaque
/// identifiers. Keeping this helper in the facade avoids generated-code
/// dependencies in the wallet member crates.
#[must_use]
pub fn identity_stack_error_from_reason(
    reason: WalletErrorReason,
    correlation_id: Option<&str>,
) -> IdentityStackError {
    IdentityStackError {
        domain: WALLET_DOMAIN.into(),
        reason_code: error_reason_code(reason),
        correlation_id: correlation_id.unwrap_or_default().to_owned(),
        ..IdentityStackError::default()
    }
}

/// Extract and validate a wallet reason from a shared ReallyMe stack envelope.
pub fn error_reason_from_identity_stack_error(
    error: &IdentityStackError,
) -> Result<WalletErrorReason, ConvertErrorReason> {
    if error.domain.as_known() != Some(WALLET_DOMAIN) {
        return Err(ConvertErrorReason::InvalidEnumValue);
    }
    let reason_code =
        i32::try_from(error.reason_code).map_err(|_| ConvertErrorReason::InvalidEnumValue)?;
    error_reason_from_i32(reason_code)
}

/// Build the generated wallet-specific envelope used at runtime and SDK edges.
#[must_use]
pub fn wallet_error_envelope_from_error(
    error: pb::WalletError,
    correlation_id: Option<&str>,
) -> pb::WalletErrorEnvelope {
    let reason = error
        .reason
        .as_known()
        .unwrap_or(WalletErrorReason::WALLET_ERROR_REASON_UNSPECIFIED);
    let stack = reallyme_ssi_proto::generated::guarded_common::IdentityStackError::default()
        .with_domain(WALLET_DOMAIN.to_i32())
        .with_reason_code(error_reason_code(reason))
        .with_correlation_id(correlation_id.unwrap_or_default());
    pb::WalletErrorEnvelope {
        stack: MessageField::some(stack),
        wallet: MessageField::some(error),
    }
}

#[path = "map_adapter_reasons.rs"]
mod map_adapter_reasons;
#[path = "map_domain_details.rs"]
mod map_domain_details;
#[path = "map_domain_reasons.rs"]
mod map_domain_reasons;
#[path = "map_execution_reasons.rs"]
mod map_execution_reasons;

pub use map_execution_reasons::{
    flow_execution_error_to_proto, map_flow_execution_detail_reason,
    map_presentation_execution_detail_reason, map_qtsp_decision_receipt_detail_reason,
    presentation_execution_error_to_proto, qtsp_decision_receipt_error_to_proto,
};

pub use map_adapter_reasons::{
    convert_error_to_proto, map_convert_detail_reason, map_convert_error_reason,
    map_proto_detail_reason, map_proto_error_reason, map_runtime_detail_reason,
    map_runtime_error_reason, proto_error_to_proto, runtime_error_to_proto,
};
#[cfg(feature = "render")]
pub use map_adapter_reasons::{
    map_render_detail_reason, map_render_error_reason, render_error_to_proto,
};
#[cfg(feature = "native")]
pub use map_domain_details::attestation_status_error_to_proto;
pub use map_domain_details::{
    attestation_error_to_proto, consent_error_to_proto, inventory_error_to_proto,
    keystore_error_to_proto, lifecycle_error_to_proto, log_error_to_proto,
    map_attestation_detail_reason, map_consent_detail_reason, map_inventory_detail_reason,
    map_keystore_detail_reason, map_lifecycle_detail_reason, map_log_detail_reason,
    map_storage_detail_reason, map_wallet_types_detail_reason, storage_error_to_proto,
    wallet_types_error_to_proto,
};
pub use map_domain_reasons::{
    flow_error_to_proto, map_attestation_error_reason, map_consent_error_reason,
    map_flow_detail_reason, map_flow_error_reason, map_inventory_error_reason,
    map_keystore_error_reason, map_lifecycle_error_reason, map_log_error_reason,
    map_storage_error_reason, map_wallet_types_error_reason,
};

#[path = "map_provider_reasons.rs"]
mod map_provider_reasons;

pub use map_provider_reasons::{
    consent_capture_store_error_to_proto, map_consent_capture_store_detail_reason,
    map_provider_contract_detail_reason, map_provider_host_capability_detail_reason,
    map_provider_transport_detail_reason, provider_contract_error_to_proto,
    provider_host_capability_error_to_proto, provider_transport_error_to_proto,
};

#[path = "map_policy_reasons.rs"]
mod map_policy_reasons;

pub use map_policy_reasons::{
    credential_mutation_error_to_proto, history_error_to_proto,
    map_credential_mutation_detail_reason, map_history_detail_reason,
    map_registration_authorization_detail_reason, map_registration_certificate_path_detail_reason,
    map_reuse_detail_reason, map_wallet_execution_detail_reason,
    registration_authorization_error_to_proto, registration_certificate_path_error_to_proto,
    reuse_error_to_proto, wallet_execution_error_to_proto,
};
