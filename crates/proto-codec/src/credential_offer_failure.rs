// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Cross-check offer control outcomes against the existing typed Wallet errors.

use buffa::Enumeration;
use reallyme_ssi_proto::generated::guarded_common::IdentityStackErrorDomain;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;

use crate::{ProtoError, ProtoErrorReason, ProtoResult};

pub(crate) fn validate_failure(
    failure: pb::AcceptCredentialOfferFailureReason,
    error: &pb::WalletErrorEnvelope,
) -> ProtoResult<()> {
    let invalid = || ProtoError::new(ProtoErrorReason::InvalidDto);
    let wallet = error.wallet.as_option().ok_or_else(invalid)?;
    let reason = wallet.reason.as_known().ok_or_else(invalid)?;
    let stack = error.stack.as_option().ok_or_else(invalid)?;
    if reason == pb::WalletErrorReason::WALLET_ERROR_REASON_UNSPECIFIED
        || stack.domain.as_known()
            != Some(IdentityStackErrorDomain::IDENTITY_STACK_ERROR_DOMAIN_WALLET)
        || stack.reason_code != u32::try_from(reason.to_i32()).map_err(|_| invalid())?
    {
        return Err(invalid());
    }
    let rejected_detail = matches!(wallet.detail.as_ref(), Some(pb::wallet_error::Detail::Consent(detail))
        if detail.as_known() == Some(pb::ConsentErrorReason::CONSENT_ERROR_REASON_USER_REJECTED));
    let unavailable_detail = matches!(wallet.detail.as_ref(), Some(pb::wallet_error::Detail::Runtime(detail))
        if detail.as_known() == Some(pb::RuntimeErrorReason::RUNTIME_ERROR_REASON_PROVIDER_CAPABILITY_UNSUPPORTED));
    let valid = match failure {
        pb::AcceptCredentialOfferFailureReason::Unspecified => false,
        pb::AcceptCredentialOfferFailureReason::UserRejected => {
            reason == pb::WalletErrorReason::WALLET_ERROR_REASON_USER_REJECTED && rejected_detail
        }
        pb::AcceptCredentialOfferFailureReason::Cancelled => {
            reason == pb::WalletErrorReason::WALLET_ERROR_REASON_POLICY_DENIED
                && wallet.detail.is_none()
        }
        pb::AcceptCredentialOfferFailureReason::CapabilityUnavailable => {
            reason == pb::WalletErrorReason::WALLET_ERROR_REASON_BACKEND_UNAVAILABLE
                && unavailable_detail
        }
        pb::AcceptCredentialOfferFailureReason::UnsupportedProfile => {
            reason == pb::WalletErrorReason::WALLET_ERROR_REASON_UNSUPPORTED_FORMAT
                && wallet.detail.is_none()
        }
        pb::AcceptCredentialOfferFailureReason::OperationFailed => {
            // Dedicated control outcomes cannot disappear into a generic
            // classification and then be guessed back from a state failure.
            !matches!(
                reason,
                pb::WalletErrorReason::WALLET_ERROR_REASON_USER_REJECTED
                    | pb::WalletErrorReason::WALLET_ERROR_REASON_UNSUPPORTED_FORMAT
            ) && !rejected_detail
                && !unavailable_detail
                && !(reason == pb::WalletErrorReason::WALLET_ERROR_REASON_POLICY_DENIED
                    && wallet.detail.is_none())
        }
    };
    if !valid {
        return Err(invalid());
    }
    Ok(())
}
