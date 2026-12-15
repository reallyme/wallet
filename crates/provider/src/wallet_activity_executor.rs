// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Correlated provider turns for the standalone Wallet activity operation.

use std::sync::Arc;

use crypto_csprng::SecureRandom;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::{
    decode::decode_wallet_provider_response, encode::encode_wallet_provider_request,
    policy_records::activity::decode_read_wallet_activity_request, MAX_WALLET_PROTO_MESSAGE_BYTES,
    MAX_WALLET_PROVIDER_PROTO_MESSAGE_BYTES,
};
use reallyme_wallet_runtime::{
    encode_wallet_activity_outcome, ActivityResult, WalletActivityCursorKey, WalletActivityError,
    WalletActivityReadPlan,
};
use reallyme_wallet_types::NonEmptyIdentifier;
use zeroize::Zeroizing;

use crate::provider_call_support::provider_request;
use crate::{
    validate_provider_descriptor, validate_provider_exchange, ProviderContractError,
    ProviderContractErrorReason as ContractReason, ProviderContractResult, ProviderExecutorId,
    ProviderInvocationMode, ProviderRequestSequence, ValidatedProviderOutcome,
};
use pb::wallet_provider_request::Request;
use pb::wallet_provider_result::Result as ProviderResult;

enum Step {
    Authorize,
    Read(Box<WalletActivityReadPlan>),
}

struct Turn {
    step: Step,
    request: pb::WalletProviderRequest,
    wire: Zeroizing<Vec<u8>>,
}

/// One Wallet activity query driven by an owning SDK's provider adapter.
pub struct WalletActivityExecutor {
    wallet: NonEmptyIdentifier,
    key: Arc<WalletActivityCursorKey>,
    client_request: pb::ReadWalletActivityRequest,
    sequence: ProviderRequestSequence,
    pending: Option<Turn>,
    response: Option<Zeroizing<Vec<u8>>>,
}

impl WalletActivityExecutor {
    /// Begin an asynchronous activity invocation with a distinct executor ID.
    pub fn new(
        descriptor: &pb::WalletProviderDescriptor,
        executor_id: ProviderExecutorId,
        wallet: NonEmptyIdentifier,
        key: Arc<WalletActivityCursorKey>,
        request: &[u8],
    ) -> ProviderContractResult<Self> {
        Self::new_with_invocation_mode(
            descriptor,
            ProviderInvocationMode::AsynchronousHost,
            executor_id,
            wallet,
            key,
            request,
        )
    }

    /// Begin a read using the provider adapter's explicitly selected mode.
    pub fn new_with_invocation_mode(
        descriptor: &pb::WalletProviderDescriptor,
        invocation_mode: ProviderInvocationMode,
        executor_id: ProviderExecutorId,
        wallet: NonEmptyIdentifier,
        key: Arc<WalletActivityCursorKey>,
        request: &[u8],
    ) -> ProviderContractResult<Self> {
        if !validate_provider_descriptor(descriptor, invocation_mode)?.wallet_activity {
            return Err(contract(ContractReason::CapabilityMissing));
        }
        let client_request = decode_read_wallet_activity_request(request)
            .map_err(|_| contract(ContractReason::ActivityRequestInvalid))?;
        let request = pb::AuthorizeWalletActivityProviderRequest {
            wallet_instance_id: wallet.as_str().into(),
            view: client_request.view,
        };
        let mut executor = Self {
            wallet,
            key,
            client_request,
            sequence: ProviderRequestSequence::new(executor_id),
            pending: None,
            response: None,
        };
        executor.schedule(Step::Authorize, request.into())?;
        Ok(executor)
    }

    /// Borrow the current encoded provider turn, if any.
    #[must_use]
    pub fn provider_request(&self) -> Option<&[u8]> {
        self.pending.as_ref().map(|turn| turn.wire.as_slice())
    }

    /// Maximum encoded provider response admitted by this executor.
    #[must_use]
    pub const fn max_provider_response_bytes(&self) -> usize {
        MAX_WALLET_PROVIDER_PROTO_MESSAGE_BYTES
    }

    /// Maximum encoded client response produced by this executor.
    #[must_use]
    pub const fn max_client_response_bytes(&self) -> usize {
        MAX_WALLET_PROTO_MESSAGE_BYTES
    }

    /// Accept one correlated provider response. Malformed or stale replies do
    /// not consume the pending turn. Only a verified, guarded page can complete.
    pub fn provide_response(
        &mut self,
        bytes: &[u8],
        random: &mut dyn SecureRandom,
    ) -> ProviderContractResult<()> {
        let pending = self.pending.as_ref().ok_or_else(invalid_state)?;
        let response = decode_wallet_provider_response(bytes).map_err(|_| codec_rejected())?;
        let outcome = validate_provider_exchange(&pending.request, &response)?;
        let step = self.pending.take().ok_or_else(invalid_state)?.step;
        if let ValidatedProviderOutcome::Error(reason) = outcome {
            return self.complete(Err(map_failure(&step, reason)));
        }
        let result = match response.outcome.as_ref() {
            Some(pb::wallet_provider_response::Outcome::Result(value)) => value.result.as_ref(),
            _ => None,
        };
        match (step, result) {
            (Step::Authorize, Some(ProviderResult::AuthorizeWalletActivity(authorization))) => {
                let Some(authorization) = authorization.authorization.as_option() else {
                    return self.complete(Err(WalletActivityError {
                        reason: pb::WalletActivityErrorReason::ProviderInvalidResponse,
                    }));
                };
                let plan = match WalletActivityReadPlan::new(
                    self.wallet.clone(),
                    &self.client_request,
                    authorization,
                    &self.key,
                    random,
                ) {
                    Ok(plan) => plan,
                    Err(error) => return self.complete(Err(error)),
                };
                let request = plan.provider_request();
                self.schedule(Step::Read(Box::new(plan)), request.into())
            }
            (Step::Read(plan), Some(ProviderResult::ReadWalletActivity(page))) => {
                let page = plan.finish(page, &self.key);
                self.complete(page)
            }
            _ => Err(invalid_state()),
        }
    }

    /// Take the generated client response once, after completion.
    pub fn take_response(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        self.response.take()
    }

    fn schedule(&mut self, step: Step, request: Request) -> ProviderContractResult<()> {
        let mut request = provider_request(request);
        self.sequence.assign(&mut request)?;
        let wire = encode_wallet_provider_request(&request).map_err(|_| codec_rejected())?;
        self.pending = Some(Turn {
            step,
            request,
            wire,
        });
        Ok(())
    }

    fn complete(
        &mut self,
        result: ActivityResult<pb::WalletActivityPage>,
    ) -> ProviderContractResult<()> {
        self.response = Some(encode_wallet_activity_outcome(result).map_err(|_| codec_rejected())?);
        Ok(())
    }
}

fn map_failure(step: &Step, reason: pb::WalletProviderErrorReason) -> WalletActivityError {
    use pb::{WalletActivityErrorReason as Reason, WalletProviderErrorReason as ProviderReason};
    WalletActivityError {
        reason: match (step, reason) {
            (_, ProviderReason::Rejected) => Reason::AuthorizationDenied,
            (_, ProviderReason::Expired) => Reason::AuthorizationExpired,
            (_, ProviderReason::UnsupportedCapability) => Reason::ProviderUnsupported,
            (Step::Read(_), ProviderReason::RevisionConflict | ProviderReason::NotFound) => {
                Reason::SnapshotUnavailable
            }
            _ => Reason::ProviderUnavailable,
        },
    }
}

fn contract(reason: ContractReason) -> ProviderContractError {
    ProviderContractError::new(reason)
}

fn invalid_state() -> ProviderContractError {
    contract(ContractReason::ActivityExecutorStateInvalid)
}

fn codec_rejected() -> ProviderContractError {
    contract(ContractReason::ActivityTurnCodecRejected)
}

#[cfg(test)]
#[path = "wallet_activity_executor_tests.rs"]
mod tests;
