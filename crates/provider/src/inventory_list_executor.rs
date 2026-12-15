// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Resumable Wallet inventory listing over one correlated provider turn at a time.

use std::sync::Arc;

use buffa::MessageField;
use crypto_csprng::SecureRandom;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::{
    convert::{credential_format_to_proto, unix_timestamp_to_proto},
    credential_inventory_list::{
        credential_inventory_expiry_window_to_proto, decode_inventory_list_provider_response,
        decode_list_credential_summaries_request, MAX_CREDENTIAL_INVENTORY_LIST_RESPONSE_BYTES,
        MAX_INVENTORY_LIST_PROVIDER_RESPONSE_BYTES,
    },
    encode::encode_wallet_provider_request,
};
use reallyme_wallet_runtime::{
    encode_inventory_list_outcome, CredentialInventoryAuthorization, CredentialInventoryCursorKey,
    CredentialInventoryListError, CredentialInventoryListErrorReason as ListReason,
    CredentialInventoryListPlan, PendingCredentialInventoryPage,
};
use reallyme_wallet_types::{NonEmptyIdentifier, UnixTimestamp};
use zeroize::Zeroizing;

use crate::inventory_list_provider_values::{
    read_authorization, read_lifecycle, read_page, read_time,
};
use crate::provider_call_support::provider_request;
use crate::validate_descriptor::validate_inventory_list_provider_descriptor;
use crate::{
    validate_provider_exchange, ProviderContractError,
    ProviderContractErrorReason as ContractReason, ProviderContractResult, ProviderExecutorId,
    ProviderInvocationMode, ProviderRequestSequence, ValidatedProviderOutcome,
};

use pb::wallet_provider_request::Request;
use pb::wallet_provider_result::Result as ProviderResult;

enum Step {
    InitialLifecycle,
    InitialTime,
    InitialGrant(UnixTimestamp),
    QueryTime(UnixTimestamp, CredentialInventoryAuthorization),
    ReadPage(CredentialInventoryListPlan),
    RecheckTime(PendingCredentialInventoryPage),
    RecheckGrant(PendingCredentialInventoryPage, UnixTimestamp),
    RecheckLifecycle(ReviewedPage),
    ReleaseTime(ReviewedPage),
}

struct ReviewedPage {
    page: PendingCredentialInventoryPage,
    observed: UnixTimestamp,
    authorization: CredentialInventoryAuthorization,
}

struct Turn {
    step: Step,
    request: pb::WalletProviderRequest,
    wire: Zeroizing<Vec<u8>>,
}

/// One standalone v1 inventory list invocation driven by an SDK adapter.
///
/// The adapter handles each provider turn and returns its encoded response.
/// Wallet holds the page and cursor key across turns and releases the client
/// response only after refreshing lifecycle, trusted time, and holder authority.
pub struct CredentialInventoryListExecutor {
    wallet: NonEmptyIdentifier,
    key: Arc<CredentialInventoryCursorKey>,
    client_request: pb::ListCredentialSummariesRequest,
    sequence: ProviderRequestSequence,
    pending: Option<Turn>,
    response: Option<Zeroizing<Vec<u8>>>,
}

impl CredentialInventoryListExecutor {
    /// Start an asynchronous invocation from an opt-in descriptor and Wallet Unit.
    /// The adapter must allocate a distinct nonzero executor ID per invocation.
    pub fn new(
        descriptor: &pb::WalletProviderDescriptor,
        executor_id: ProviderExecutorId,
        wallet: NonEmptyIdentifier,
        key: Arc<CredentialInventoryCursorKey>,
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

    /// Start an invocation in the adapter's explicitly selected mode.
    ///
    /// The provider descriptor must declare the same mode and opt into
    /// inventory listing. The adapter selects the Wallet Unit and allocates
    /// a distinct nonzero executor ID for each invocation.
    pub fn new_with_invocation_mode(
        descriptor: &pb::WalletProviderDescriptor,
        required_mode: ProviderInvocationMode,
        executor_id: ProviderExecutorId,
        wallet: NonEmptyIdentifier,
        key: Arc<CredentialInventoryCursorKey>,
        request: &[u8],
    ) -> ProviderContractResult<Self> {
        validate_inventory_list_provider_descriptor(descriptor, required_mode)?;
        let client_request = decode_list_credential_summaries_request(request)
            .map_err(|_| contract(ContractReason::InventoryRequestInvalid))?;
        let mut executor = Self {
            wallet,
            key,
            client_request,
            sequence: ProviderRequestSequence::new(executor_id),
            pending: None,
            response: None,
        };
        executor.lifecycle_turn(Step::InitialLifecycle)?;
        Ok(executor)
    }

    /// Borrow the current encoded provider request, if a host response is required.
    #[must_use]
    pub fn provider_request(&self) -> Option<&[u8]> {
        self.pending.as_ref().map(|turn| turn.wire.as_slice())
    }

    /// Maximum provider response bytes accepted by this executor.
    #[must_use]
    pub const fn max_provider_response_bytes(&self) -> usize {
        MAX_INVENTORY_LIST_PROVIDER_RESPONSE_BYTES
    }

    /// Maximum bytes returned by `take_response`, including a continuation cursor.
    #[must_use]
    pub const fn max_client_response_bytes(&self) -> usize {
        MAX_CREDENTIAL_INVENTORY_LIST_RESPONSE_BYTES
    }

    /// Accept a correlated provider response and advance exactly one turn.
    ///
    /// A malformed or stale reply never consumes the pending turn. The host can
    /// drop the executor to cancel it without releasing any buffered summaries.
    /// The local secure random source is used only if a continuation is needed.
    pub fn provide_response(
        &mut self,
        wire: &[u8],
        random: &mut dyn SecureRandom,
    ) -> ProviderContractResult<()> {
        let pending = self.pending.as_ref().ok_or_else(invalid_state)?;
        let mut response =
            decode_inventory_list_provider_response(wire).map_err(|_| codec_rejected())?;
        let outcome = validate_provider_exchange(&pending.request, &response)?;
        let result = match &mut response.outcome {
            Some(pb::wallet_provider_response::Outcome::Result(result)) => result.result.take(),
            _ => None,
        };
        let step = self.pending.take().ok_or_else(invalid_state)?.step;
        match (outcome, result) {
            (ValidatedProviderOutcome::Success, Some(result)) => self.advance(step, result, random),
            (ValidatedProviderOutcome::Error(reason), _) => self.reject_turn(step, reason),
            _ => Err(invalid_state()),
        }
    }

    /// Take the encoded standalone result once. A pending page is never exposed.
    pub fn take_response(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        self.response.take()
    }

    fn advance(
        &mut self,
        step: Step,
        mut result: ProviderResult,
        random: &mut dyn SecureRandom,
    ) -> ProviderContractResult<()> {
        match (step, &mut result) {
            (Step::InitialLifecycle, ProviderResult::GetWalletLifecycle(response)) => {
                if let Err(error) = read_lifecycle(&self.wallet, response) {
                    return self.complete(Err(error));
                }
                self.clock_turn(Step::InitialTime)
            }
            (Step::InitialTime, ProviderResult::ReadTrustedTime(response)) => {
                let now = match read_time(response) {
                    Ok(now) => now,
                    Err(error) => return self.complete(Err(error)),
                };
                self.grant_turn(Step::InitialGrant(now), now)
            }
            (Step::InitialGrant(initial), ProviderResult::AuthorizeInventoryList(response)) => {
                let grant = match read_authorization(&self.wallet, response) {
                    Ok(grant) => grant,
                    Err(error) => return self.complete(Err(error)),
                };
                self.clock_turn(Step::QueryTime(initial, grant))
            }
            (Step::QueryTime(initial, grant), ProviderResult::ReadTrustedTime(response)) => {
                let now = match read_time(response) {
                    Ok(now) if now >= initial => now,
                    Ok(_) => {
                        return self.complete(Err(list_error(ListReason::ProviderUnavailable)))
                    }
                    Err(error) => return self.complete(Err(error)),
                };
                let plan = match CredentialInventoryListPlan::new(
                    self.wallet.clone(),
                    grant,
                    &self.client_request,
                    now,
                    &self.key,
                ) {
                    Ok(plan) => plan,
                    Err(error) => return self.complete(Err(error)),
                };
                self.page_turn(plan)
            }
            (Step::ReadPage(plan), ProviderResult::ReadInventoryPage(response)) => {
                let page = match read_page(
                    &self.wallet,
                    plan.query().limit,
                    plan.local_status(),
                    plan.expiry_window(),
                    response,
                )
                .and_then(|page| plan.hold_page(page, || random))
                {
                    Ok(page) => page,
                    Err(error) => return self.complete(Err(error)),
                };
                self.clock_turn(Step::RecheckTime(page))
            }
            (Step::RecheckTime(page), ProviderResult::ReadTrustedTime(response)) => {
                let observed = match read_time(response).and_then(|time| {
                    page.require_preliminary_authority(time)?;
                    Ok(time)
                }) {
                    Ok(observed) => observed,
                    Err(error) => return self.complete(Err(error)),
                };
                self.grant_turn(Step::RecheckGrant(page, observed), observed)
            }
            (
                Step::RecheckGrant(page, observed),
                ProviderResult::AuthorizeInventoryList(response),
            ) => {
                let authorization = match read_authorization(&self.wallet, response) {
                    Ok(authorization) => authorization,
                    Err(error) => return self.complete(Err(error)),
                };
                self.lifecycle_turn(Step::RecheckLifecycle(ReviewedPage {
                    page,
                    observed,
                    authorization,
                }))
            }
            (Step::RecheckLifecycle(reviewed), ProviderResult::GetWalletLifecycle(response)) => {
                if let Err(error) = read_lifecycle(&self.wallet, response) {
                    return self.complete(Err(error));
                }
                self.clock_turn(Step::ReleaseTime(reviewed))
            }
            (Step::ReleaseTime(reviewed), ProviderResult::ReadTrustedTime(response)) => {
                let result = read_time(response).and_then(|completed| {
                    reviewed.page.finish(
                        reviewed.authorization,
                        reviewed.observed,
                        completed,
                        &self.key,
                    )
                });
                self.complete(result)
            }
            _ => Err(invalid_state()),
        }
    }

    fn reject_turn(
        &mut self,
        step: Step,
        reason: pb::WalletProviderErrorReason,
    ) -> ProviderContractResult<()> {
        use pb::WalletProviderErrorReason as WireReason;

        let reason = match (step, reason) {
            (Step::InitialGrant(_) | Step::RecheckGrant(_, _), WireReason::Rejected) => {
                ListReason::AuthorizationDenied
            }
            (Step::ReadPage(plan), WireReason::RevisionConflict)
                if plan.query().generation.is_some() =>
            {
                ListReason::InventoryChanged
            }
            (Step::ReadPage(plan), WireReason::UnsupportedCapability)
                if plan.local_status().is_some() || plan.expiry_window().is_some() =>
            {
                ListReason::SelectorUnsupported
            }
            _ => ListReason::ProviderUnavailable,
        };
        self.complete(Err(list_error(reason)))
    }

    fn complete(
        &mut self,
        result: Result<pb::CredentialInventoryPage, CredentialInventoryListError>,
    ) -> ProviderContractResult<()> {
        self.response = Some(encode_inventory_list_outcome(result).map_err(|_| codec_rejected())?);
        Ok(())
    }

    fn lifecycle_turn(&mut self, step: Step) -> ProviderContractResult<()> {
        let request = pb::GetWalletLifecycleProviderRequest {
            wallet_instance_id: self.wallet.as_str().into(),
        };
        self.schedule(step, request.into())
    }

    fn clock_turn(&mut self, step: Step) -> ProviderContractResult<()> {
        self.schedule(step, pb::ReadTrustedTimeProviderRequest::default().into())
    }

    fn grant_turn(&mut self, step: Step, now: UnixTimestamp) -> ProviderContractResult<()> {
        let request = pb::AuthorizeInventoryListProviderRequest {
            wallet_instance_id: self.wallet.as_str().into(),
            observed_at: MessageField::some(unix_timestamp_to_proto(now)),
        };
        self.schedule(step, request.into())
    }

    fn page_turn(&mut self, plan: CredentialInventoryListPlan) -> ProviderContractResult<()> {
        let query = plan.query();
        let request = pb::ReadInventoryPageProviderRequest {
            wallet_instance_id: self.wallet.as_str().into(),
            holder_key_handle_id: query.holder.as_str().into(),
            page_size: u32::from(query.limit.get()),
            format: query
                .format
                .map(|format| credential_format_to_proto(format).into()),
            after_credential_id: query.after.map(|after| after.as_str().into()),
            generation: query.generation.map(|generation| generation.value()),
            local_status: plan.local_status().map(Into::into),
            expiry_window: plan
                .expiry_window()
                .map(credential_inventory_expiry_window_to_proto)
                .into(),
        };
        self.schedule(Step::ReadPage(plan), request.into())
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
}

fn list_error(reason: ListReason) -> CredentialInventoryListError {
    CredentialInventoryListError { reason }
}

fn contract(reason: ContractReason) -> ProviderContractError {
    ProviderContractError::new(reason)
}

fn invalid_state() -> ProviderContractError {
    contract(ContractReason::InventoryExecutorStateInvalid)
}

fn codec_rejected() -> ProviderContractError {
    contract(ContractReason::InventoryTurnCodecRejected)
}

#[cfg(test)]
#[path = "inventory_list_executor_tests.rs"]
mod tests;
