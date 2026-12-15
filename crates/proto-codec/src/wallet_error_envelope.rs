// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validate the common and Wallet-owned reason as one cross-repository error.

use buffa::Enumeration;
use reallyme_ssi_proto::generated::guarded_common::IdentityStackErrorDomain;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;

use crate::{ProtoError, ProtoErrorReason, ProtoResult};

pub(crate) fn validated_wallet_error(
    envelope: &pb::WalletErrorEnvelope,
) -> ProtoResult<(&pb::WalletError, pb::WalletErrorReason)> {
    let invalid = || ProtoError::new(ProtoErrorReason::InvalidDto);
    let wallet = envelope.wallet.as_option().ok_or_else(invalid)?;
    let reason = wallet.reason.as_known().ok_or_else(invalid)?;
    let stack = envelope.stack.as_option().ok_or_else(invalid)?;
    // The shared code is meaningful only within its owning domain. Both
    // representations must agree before a caller acts on the error.
    if reason == pb::WalletErrorReason::WALLET_ERROR_REASON_UNSPECIFIED
        || stack.domain.as_known()
            != Some(IdentityStackErrorDomain::IDENTITY_STACK_ERROR_DOMAIN_WALLET)
        || stack.reason_code != u32::try_from(reason.to_i32()).map_err(|_| invalid())?
    {
        return Err(invalid());
    }
    Ok((wallet, reason))
}

pub(crate) fn validate_operation_error(response: &pb::WalletOperationResponse) -> ProtoResult<()> {
    if let Some(pb::wallet_operation_response::Outcome::Error(error)) = response.outcome.as_ref() {
        validated_wallet_error(error)?;
    }
    Ok(())
}
