// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Host-driven suspension, live authorization, and correlation tests.

use buffa::MessageField;
use crypto_csprng::OsSecureRandom;
use reallyme_wallet_proto::SecretBytes;
use reallyme_wallet_proto_codec::{
    convert::credential_format_to_proto,
    credential_inventory_list::{
        decode_list_credential_summaries_response, encode_list_credential_summaries_request,
        MAX_CREDENTIAL_INVENTORY_LIST_RESPONSE_BYTES,
    },
    decode::decode_wallet_provider_request,
    encode::encode_wallet_provider_response,
};
use reallyme_wallet_types::{CredentialFormat, WalletTypesError};
use thiserror::Error;
use zeroize::Zeroizing;

use std::sync::Arc;

use reallyme_wallet_runtime::{CredentialInventoryCursorKey, CredentialInventoryListError};
use reallyme_wallet_types::NonEmptyIdentifier;

use super::{pb, ContractReason, CredentialInventoryListExecutor, ProviderResult, Request};
use crate::{
    build_inventory_list_provider_descriptor, build_inventory_list_provider_descriptor_for_mode,
    build_provider_descriptor, ProviderInvocationMode, INVENTORY_LIST_PROVIDER_CAPABILITIES,
};
use crate::{
    validate_descriptor::validate_inventory_list_provider_descriptor, ProviderContractError,
    ProviderExecutorId,
};
use pb::list_credential_summaries_response::Outcome;
use pb::wallet_provider_response::Outcome as ProviderOutcome;

const WALLET: &str = "wallet-inventory-fixture";
const HOLDER: &str = "holder-fixture";

#[derive(Debug, Error)]
enum TestError {
    #[error("provider")]
    Provider(#[from] ProviderContractError),
    #[error("protobuf")]
    Proto(#[from] reallyme_wallet_proto_codec::ProtoError),
    #[error("wallet types")]
    WalletTypes(#[from] WalletTypesError),
    #[error("inventory list")]
    List(#[from] CredentialInventoryListError),
    #[error("unexpected executor phase")]
    Phase,
}

struct Host {
    holder: &'static str,
    scope: u8,
    now: i64,
    deadline: i64,
    denied: bool,
    withdrawn: bool,
    revision: u64,
    page_reads: usize,
    grant_reads: usize,
    lifecycle_reads: usize,
    revoked_page: RevokedPage,
}

#[derive(Default)]
enum RevokedPage {
    #[default]
    Confirmed,
    MissingConfirmation,
    Unsupported,
    WrongStatus,
}

impl Default for Host {
    fn default() -> Self {
        Self {
            holder: HOLDER,
            scope: 1,
            now: 20,
            deadline: 100,
            denied: false,
            withdrawn: false,
            revision: 1,
            page_reads: 0,
            grant_reads: 0,
            lifecycle_reads: 0,
            revoked_page: RevokedPage::Confirmed,
        }
    }
}

impl Host {
    fn answer(
        &mut self,
        request: &pb::WalletProviderRequest,
    ) -> Result<ProviderOutcome, TestError> {
        let result: ProviderResult = match request.request.as_ref() {
            Some(Request::GetWalletLifecycle(get)) => {
                self.lifecycle_reads += 1;
                assert_eq!(get.wallet_instance_id.as_str(), WALLET);
                let (state, event, kind) = if self.withdrawn {
                    (
                        pb::WalletLifecycleState::Withdrawn,
                        pb::WalletLifecycleEvent::CompleteWithdrawal,
                        pb::WalletLifecycleEvidenceKind::Withdrawal,
                    )
                } else {
                    (
                        pb::WalletLifecycleState::Active,
                        pb::WalletLifecycleEvent::CompleteProvisioning,
                        pb::WalletLifecycleEvidenceKind::Provisioning,
                    )
                };
                let record = pb::WalletLifecycleRecord::default()
                    .with_wallet_instance_id(WALLET)
                    .with_state(state)
                    .with_updated_at(pb::UnixTimestamp { seconds: 19 })
                    .with_last_event(event)
                    .with_last_evidence(
                        pb::WalletLifecycleEvidenceRecord::default()
                            .with_id("fixture-evidence")
                            .with_wallet_instance_id(WALLET)
                            .with_kind(kind)
                            .with_event(event)
                            .with_occurred_at(pb::UnixTimestamp { seconds: 19 })
                            .with_authority_id("fixture-authority")
                            .with_evidence_ref("fixture-reference")
                            .with_evidence_digest(vec![3; 32]),
                    );
                pb::GetWalletLifecycleProviderResponse::default()
                    .with_record(record)
                    .with_revision(pb::RecordRevision { value: 1 })
                    .into()
            }
            Some(Request::ReadTrustedTime(_)) => pb::ReadTrustedTimeProviderResponse {
                observed_at: MessageField::some(pb::UnixTimestamp { seconds: self.now }),
            }
            .into(),
            Some(Request::AuthorizeInventoryList(authority)) => {
                assert_eq!(authority.wallet_instance_id.as_str(), WALLET);
                assert_eq!(
                    authority.observed_at.as_option().map(|time| time.seconds),
                    Some(self.now)
                );
                self.grant_reads += 1;
                if self.denied {
                    return Ok(provider_error(pb::WalletProviderErrorReason::Rejected));
                }
                pb::AuthorizeInventoryListProviderResponse::default()
                    .with_wallet_instance_id(WALLET)
                    .with_holder_key_handle_id(self.holder)
                    .with_grant_scope(vec![self.scope; 32])
                    .with_valid_until(pb::UnixTimestamp {
                        seconds: self.deadline,
                    })
                    .into()
            }
            Some(Request::ReadInventoryPage(query)) => {
                self.page_reads += 1;
                assert_eq!(query.wallet_instance_id.as_str(), WALLET);
                assert_eq!(query.holder_key_handle_id.as_str(), HOLDER);
                assert_eq!(query.page_size, 1);
                assert_eq!(
                    query.format.and_then(|format| format.as_known()),
                    Some(credential_format_to_proto(CredentialFormat::Mdoc))
                );
                if query.generation.is_some_and(|value| value != self.revision) {
                    return Ok(provider_error(
                        pb::WalletProviderErrorReason::RevisionConflict,
                    ));
                }
                let first = query.after_credential_id.is_none();
                assert_eq!(query.generation.is_none(), first);
                if let Some(after) = query.after_credential_id.as_ref() {
                    assert_eq!(after.as_str(), "credential-1");
                }
                let requested = query.local_status.and_then(|status| status.as_known());
                assert!(
                    requested.is_none()
                        || requested == Some(pb::CredentialLifecycleStatus::Revoked)
                );
                if requested.is_some() && matches!(self.revoked_page, RevokedPage::Unsupported) {
                    return Ok(provider_error(
                        pb::WalletProviderErrorReason::UnsupportedCapability,
                    ));
                }
                let status = match self.revoked_page {
                    RevokedPage::WrongStatus => pb::CredentialLifecycleStatus::Active,
                    _ => requested.unwrap_or(pb::CredentialLifecycleStatus::Active),
                };
                let mut summary = pb::CredentialInventorySummary::default()
                    .with_credential_id(if first {
                        "credential-1"
                    } else {
                        "credential-2"
                    })
                    .with_format(credential_format_to_proto(CredentialFormat::Mdoc))
                    .with_status(status)
                    .with_received_at(pb::UnixTimestamp { seconds: 10 });
                if let Some(window) = query.expiry_window.as_option() {
                    summary.issuer_valid_until = window.from_inclusive.clone();
                }
                let row = pb::InventoryPageProviderRow::default()
                    .with_summary(summary)
                    .with_holder_key_handle_id(HOLDER);
                let mut response = pb::ReadInventoryPageProviderResponse::default()
                    .with_wallet_instance_id(WALLET)
                    .with_storage_profile(pb::CredentialInventoryStorageProfile::FullRecordLocalV1)
                    .with_generation(self.revision)
                    .with_rows(vec![row])
                    .with_has_more(first);
                if requested.is_some()
                    && matches!(self.revoked_page, RevokedPage::MissingConfirmation)
                {
                    response.rows.clear();
                    response.has_more = false;
                } else {
                    response.applied_local_status = query.local_status;
                    response.applied_expiry_window = query.expiry_window.clone();
                }
                response.into()
            }
            _ => return Err(TestError::Phase),
        };
        Ok(pb::WalletProviderResult {
            result: Some(result),
        }
        .into())
    }
}

fn provider_error(reason: pb::WalletProviderErrorReason) -> ProviderOutcome {
    ProviderOutcome::Error(Box::new(pb::WalletProviderError {
        reason: reason.into(),
    }))
}

fn cursor_key() -> Result<Arc<CredentialInventoryCursorKey>, TestError> {
    Ok(Arc::new(CredentialInventoryCursorKey::new(
        Box::new([1; 32]).into(),
    )?))
}

fn client_request(cursor: SecretBytes) -> Result<Zeroizing<Vec<u8>>, TestError> {
    Ok(encode_list_credential_summaries_request(
        &pb::ListCredentialSummariesRequest {
            page_size: 1,
            cursor,
            format: Some(credential_format_to_proto(CredentialFormat::Mdoc).into()),
            local_status: None,
            expiry_window: MessageField::none(),
        },
    )?)
}

fn executor(
    id: u64,
    key: Arc<CredentialInventoryCursorKey>,
    cursor: SecretBytes,
) -> Result<CredentialInventoryListExecutor, TestError> {
    Ok(CredentialInventoryListExecutor::new(
        &build_inventory_list_provider_descriptor(),
        ProviderExecutorId::new(id)?,
        NonEmptyIdentifier::try_from(WALLET)?,
        key,
        &client_request(cursor)?,
    )?)
}

fn native_executor(id: u64) -> Result<CredentialInventoryListExecutor, TestError> {
    let mode = ProviderInvocationMode::SynchronousNative;
    Ok(CredentialInventoryListExecutor::new_with_invocation_mode(
        &build_inventory_list_provider_descriptor_for_mode(mode),
        mode,
        ProviderExecutorId::new(id)?,
        NonEmptyIdentifier::try_from(WALLET)?,
        cursor_key()?,
        &client_request(SecretBytes::default())?,
    )?)
}

fn request(exec: &CredentialInventoryListExecutor) -> Result<pb::WalletProviderRequest, TestError> {
    Ok(decode_wallet_provider_request(
        exec.provider_request().ok_or(TestError::Phase)?,
    )?)
}

fn response(
    request: &pb::WalletProviderRequest,
    outcome: ProviderOutcome,
) -> Result<Zeroizing<Vec<u8>>, TestError> {
    Ok(encode_wallet_provider_response(
        &pb::WalletProviderResponse {
            contract_version: request.contract_version,
            executor_id: request.executor_id,
            request_id: request.request_id,
            outcome: Some(outcome),
        },
    )?)
}

fn advance(exec: &mut CredentialInventoryListExecutor, host: &mut Host) -> Result<(), TestError> {
    let request = request(exec)?;
    let wire = response(&request, host.answer(&request)?)?;
    exec.provide_response(&wire, &mut OsSecureRandom)?;
    Ok(())
}

fn suspend_at_page(
    exec: &mut CredentialInventoryListExecutor,
    host: &mut Host,
) -> Result<(), TestError> {
    for _ in 0..4 {
        assert!(exec.take_response().is_none());
        advance(exec, host)?;
    }
    assert!(matches!(
        request(exec)?.request.as_ref(),
        Some(Request::ReadInventoryPage(_))
    ));
    assert_eq!(host.page_reads, 0);
    Ok(())
}

fn complete(
    exec: &mut CredentialInventoryListExecutor,
    host: &mut Host,
) -> Result<Outcome, TestError> {
    for _ in 0..10 {
        if let Some(result) = exec.take_response() {
            assert!(exec.provider_request().is_none());
            assert!(exec.take_response().is_none());
            let mut response = decode_list_credential_summaries_response(&result)?;
            return response.outcome.take().ok_or(TestError::Phase);
        }
        advance(exec, host)?;
    }
    Err(TestError::Phase)
}

#[test]
fn provider_must_apply_the_revoked_selector_even_for_an_empty_page() -> Result<(), TestError> {
    use pb::CredentialInventoryListErrorReason as Reason;

    let filter = pb::CredentialLifecycleStatus::Revoked;
    let bytes = encode_list_credential_summaries_request(
        &pb::ListCredentialSummariesRequest::default()
            .with_page_size(1_u32)
            .with_format(credential_format_to_proto(CredentialFormat::Mdoc))
            .with_local_status(filter),
    )?;
    for (id, page, expected) in [
        (1, RevokedPage::Confirmed, None),
        (
            2,
            RevokedPage::MissingConfirmation,
            Some(Reason::SelectorUnsupported),
        ),
        (
            3,
            RevokedPage::Unsupported,
            Some(Reason::SelectorUnsupported),
        ),
        (
            4,
            RevokedPage::WrongStatus,
            Some(Reason::ProviderInvalidResponse),
        ),
    ] {
        let mut host = Host {
            revoked_page: page,
            ..Host::default()
        };
        let mut executor = CredentialInventoryListExecutor::new(
            &build_inventory_list_provider_descriptor(),
            ProviderExecutorId::new(id)?,
            NonEmptyIdentifier::try_from(WALLET)?,
            cursor_key()?,
            &bytes,
        )?;
        suspend_at_page(&mut executor, &mut host)?;
        let page_request = request(&executor)?;
        assert!(
            matches!(page_request.request.as_ref(), Some(Request::ReadInventoryPage(query))
            if query.local_status.and_then(|status| status.as_known()) == Some(filter))
        );
        let result = complete(&mut executor, &mut host)?;
        if let Some(expected) = expected {
            assert!(matches!(result, Outcome::Error(reason)
                if reason.as_known() == Some(expected)));
            assert_eq!(host.grant_reads, 1);
        } else {
            assert!(matches!(&result, Outcome::Page(page)
                if page.summaries.len() == 1 && page.summaries[0].status.as_known() == Some(filter)
                && !page.next_cursor.is_empty()));
        }
    }
    Ok(())
}

#[test]
fn provider_expiry_query_rejects_unconfirmed_bounds_and_unknown_expiry() -> Result<(), TestError> {
    use pb::CredentialInventoryListErrorReason as Reason;

    let window = pb::CredentialInventoryExpiryWindow::default()
        .with_from_inclusive(pb::UnixTimestamp { seconds: 30 })
        .with_before_exclusive(pb::UnixTimestamp { seconds: 60 });
    let bytes = encode_list_credential_summaries_request(
        &pb::ListCredentialSummariesRequest::default()
            .with_page_size(1_u32)
            .with_format(credential_format_to_proto(CredentialFormat::Mdoc))
            .with_expiry_window(window.clone()),
    )?;
    for (id, expected) in [
        (1, None),
        (2, Some(Reason::SelectorUnsupported)),
        (3, Some(Reason::ProviderInvalidResponse)),
        (4, Some(Reason::ProviderInvalidResponse)),
    ] {
        let mut exec = CredentialInventoryListExecutor::new(
            &build_inventory_list_provider_descriptor(),
            ProviderExecutorId::new(id)?,
            NonEmptyIdentifier::try_from(WALLET)?,
            cursor_key()?,
            &bytes,
        )?;
        let mut host = Host::default();
        suspend_at_page(&mut exec, &mut host)?;
        let request = request(&exec)?;
        assert!(
            matches!(request.request.as_ref(), Some(Request::ReadInventoryPage(query))
            if query.expiry_window.as_option() == Some(&window))
        );
        let mut page_outcome = host.answer(&request)?;
        let ProviderOutcome::Result(result) = &mut page_outcome else {
            return Err(TestError::Phase);
        };
        let Some(ProviderResult::ReadInventoryPage(page)) = result.result.as_mut() else {
            return Err(TestError::Phase);
        };
        match id {
            2 => page.applied_expiry_window = MessageField::none(),
            3 => {
                page.applied_expiry_window = MessageField::some(
                    window
                        .clone()
                        .with_before_exclusive(pb::UnixTimestamp { seconds: 61 }),
                );
            }
            4 => {
                let row = page.rows.get_mut(0).ok_or(TestError::Phase)?;
                let mut summary = row.summary.as_option().cloned().ok_or(TestError::Phase)?;
                summary.issuer_valid_until = MessageField::none();
                row.summary = MessageField::some(summary);
            }
            _ => {}
        }
        exec.provide_response(&response(&request, page_outcome)?, &mut OsSecureRandom)?;
        let outcome = complete(&mut exec, &mut host)?;
        if let Some(expected) = expected {
            assert!(
                matches!(outcome, Outcome::Error(reason) if reason.as_known() == Some(expected))
            );
            assert_eq!(host.grant_reads, 1);
        } else {
            assert!(matches!(&outcome, Outcome::Page(page)
                if page.summaries[0].issuer_valid_until.as_option().map(|time| time.seconds) == Some(30)));
        }
    }
    Ok(())
}

#[test]
fn inventory_turns_are_opt_in() -> Result<(), TestError> {
    let mut descriptor = build_provider_descriptor(ProviderInvocationMode::AsynchronousHost);
    assert!(matches!(
        CredentialInventoryListExecutor::new(&descriptor, ProviderExecutorId::new(1)?,
            NonEmptyIdentifier::try_from(WALLET)?, cursor_key()?, &client_request(SecretBytes::default())?),
        Err(error) if error.reason == ContractReason::CapabilityMissing
    ));
    descriptor
        .capabilities
        .push(INVENTORY_LIST_PROVIDER_CAPABILITIES[0].into());
    assert!(matches!(
        validate_inventory_list_provider_descriptor(&descriptor, ProviderInvocationMode::AsynchronousHost),
        Err(error) if error.reason == ContractReason::CapabilityMissing
    ));
    Ok(())
}

#[test]
fn inventory_adapter_must_select_the_descriptor_mode_and_opt_in() -> Result<(), TestError> {
    use ProviderInvocationMode::{AsynchronousHost, SynchronousNative};

    let request = client_request(SecretBytes::default())?;
    for (descriptor, required_mode, reason) in [
        (
            build_inventory_list_provider_descriptor(),
            SynchronousNative,
            ContractReason::InvocationModeMismatch,
        ),
        (
            build_inventory_list_provider_descriptor_for_mode(SynchronousNative),
            AsynchronousHost,
            ContractReason::InvocationModeMismatch,
        ),
        (
            build_provider_descriptor(SynchronousNative),
            SynchronousNative,
            ContractReason::CapabilityMissing,
        ),
    ] {
        assert!(matches!(
            CredentialInventoryListExecutor::new_with_invocation_mode(
                &descriptor,
                required_mode,
                ProviderExecutorId::new(1)?,
                NonEmptyIdentifier::try_from(WALLET)?,
                cursor_key()?,
                &request,
            ),
            Err(error) if error.reason == reason
        ));
    }
    Ok(())
}

#[test]
fn native_inventory_returns_a_bounded_page_after_the_same_provider_rechecks(
) -> Result<(), TestError> {
    let mut exec = native_executor(1)?;
    let mut host = Host::default();
    suspend_at_page(&mut exec, &mut host)?;
    for _ in 0..4 {
        advance(&mut exec, &mut host)?;
        assert!(exec.take_response().is_none());
    }
    advance(&mut exec, &mut host)?;
    let wire = exec.take_response().ok_or(TestError::Phase)?;
    assert_eq!(
        exec.max_client_response_bytes(),
        MAX_CREDENTIAL_INVENTORY_LIST_RESPONSE_BYTES
    );
    assert!(wire.len() <= exec.max_client_response_bytes());
    assert!(
        matches!(decode_list_credential_summaries_response(&wire)?.outcome.as_ref(),
        Some(Outcome::Page(page)) if page.summaries.len() == 1 && !page.next_cursor.is_empty())
    );
    assert_eq!(host.page_reads, 1);
    assert_eq!(host.grant_reads, 2);
    assert_eq!(host.lifecycle_reads, 2);
    assert!(exec.provider_request().is_none());
    assert!(exec.take_response().is_none());
    Ok(())
}

#[test]
fn awaits_and_reauthorizes_each_page_before_releasing_a_continuation() -> Result<(), TestError> {
    let key = cursor_key()?;
    let mut host = Host::default();
    let mut first = executor(1, Arc::clone(&key), SecretBytes::default())?;
    suspend_at_page(&mut first, &mut host)?;
    advance(&mut first, &mut host)?;
    assert!(first.take_response().is_none());
    let mut outcome = complete(&mut first, &mut host)?;
    let Outcome::Page(page) = &mut outcome else {
        return Err(TestError::Phase);
    };
    assert_eq!(page.summaries.len(), 1);
    assert_eq!(page.summaries[0].credential_id.as_str(), "credential-1");
    assert!(!page.next_cursor.is_empty());
    assert_eq!(host.grant_reads, 2);
    assert_eq!(host.lifecycle_reads, 2);

    let mut next = executor(2, Arc::clone(&key), page.next_cursor.clone())?;
    let outcome = complete(&mut next, &mut host)?;
    let Outcome::Page(page_two) = &outcome else {
        return Err(TestError::Phase);
    };
    assert_eq!(page_two.summaries.len(), 1);
    assert_eq!(page_two.summaries[0].credential_id.as_str(), "credential-2");
    assert!(page_two.next_cursor.is_empty());

    let mut conflicting = executor(3, key, core::mem::take(&mut page.next_cursor))?;
    host.revision = 2;
    assert!(
        matches!(complete(&mut conflicting, &mut host)?, Outcome::Error(error)
        if error.as_known() == Some(pb::CredentialInventoryListErrorReason::InventoryChanged))
    );
    Ok(())
}

#[test]
fn revocation_reassignment_scope_change_and_withdrawal_deny_a_suspended_page(
) -> Result<(), TestError> {
    enum Change {
        Revoke,
        Reassign,
        Regrant,
        Withdraw,
    }
    for change in [
        Change::Revoke,
        Change::Reassign,
        Change::Regrant,
        Change::Withdraw,
    ] {
        let async_executor = executor(1, cursor_key()?, SecretBytes::default())?;
        for mut exec in [async_executor, native_executor(2)?] {
            let mut host = Host::default();
            suspend_at_page(&mut exec, &mut host)?;

            match change {
                Change::Revoke => host.denied = true,
                Change::Reassign => host.holder = "holder-reassigned",
                Change::Regrant => host.scope = 2,
                Change::Withdraw => host.withdrawn = true,
            }
            assert!(
                matches!(complete(&mut exec, &mut host)?, Outcome::Error(error)
                if error.as_known() == Some(pb::CredentialInventoryListErrorReason::AuthorizationDenied))
            );
            assert_eq!(host.page_reads, 1);
        }
    }
    Ok(())
}

#[test]
fn expiry_during_the_page_read_or_at_the_final_clock_prevents_release() -> Result<(), TestError> {
    for expire_at_final_clock in [false, true] {
        let async_executor = executor(1, cursor_key()?, SecretBytes::default())?;
        for mut exec in [async_executor, native_executor(2)?] {
            let mut host = Host {
                deadline: 21,
                ..Host::default()
            };
            suspend_at_page(&mut exec, &mut host)?;
            if expire_at_final_clock {
                for _ in 0..4 {
                    advance(&mut exec, &mut host)?;
                }
                assert!(exec.take_response().is_none());
            }
            host.now = 21;
            assert!(
                matches!(complete(&mut exec, &mut host)?, Outcome::Error(error)
                if error.as_known() == Some(pb::CredentialInventoryListErrorReason::AuthorizationExpired))
            );
        }
    }
    Ok(())
}

#[test]
fn rejects_stale_cross_executor_and_wrong_method_replies_without_consuming_the_page_turn(
) -> Result<(), TestError> {
    let mut host = Host::default();
    let mut exec = executor(9, cursor_key()?, SecretBytes::default())?;
    suspend_at_page(&mut exec, &mut host)?;
    let pending = request(&exec)?;

    let mut stale = request(&exec)?;
    stale.request_id = 1;
    let mut other = request(&exec)?;
    other.executor_id = 10;
    let wrong_method: ProviderResult = pb::ReadTrustedTimeProviderResponse::default().into();
    for (header, outcome, expected) in [
        (
            stale,
            provider_error(pb::WalletProviderErrorReason::Rejected),
            ContractReason::ResponseRequestMismatch,
        ),
        (
            other,
            provider_error(pb::WalletProviderErrorReason::Rejected),
            ContractReason::ResponseExecutorMismatch,
        ),
        (
            request(&exec)?,
            pb::WalletProviderResult {
                result: Some(wrong_method),
            }
            .into(),
            ContractReason::ResponseResultMismatch,
        ),
    ] {
        assert!(
            matches!(exec.provide_response(&response(&header, outcome)?, &mut OsSecureRandom),
            Err(error) if error.reason == expected)
        );
        assert_eq!(request(&exec)?, pending);
        assert!(exec.take_response().is_none());
    }
    assert_eq!(host.page_reads, 0);
    assert!(matches!(complete(&mut exec, &mut host)?, Outcome::Page(_)));
    Ok(())
}

#[test]
fn inventory_turn_codec_accepts_a_full_page_with_maximum_identifiers() -> Result<(), TestError> {
    use reallyme_wallet_proto_codec::credential_inventory_list::{
        decode_inventory_list_provider_response, MAX_CREDENTIAL_INVENTORY_PAGE_SIZE,
        MAX_INVENTORY_LIST_PROVIDER_RESPONSE_BYTES,
    };

    let summary = pb::CredentialInventorySummary::default()
        .with_credential_id("r".repeat(256))
        .with_format(credential_format_to_proto(CredentialFormat::Mdoc))
        .with_status(pb::CredentialLifecycleStatus::Active)
        .with_received_at(pb::UnixTimestamp { seconds: 20 });
    let row = pb::InventoryPageProviderRow::default()
        .with_summary(summary)
        .with_holder_key_handle_id("h".repeat(256));
    let page = pb::ReadInventoryPageProviderResponse::default()
        .with_wallet_instance_id(WALLET)
        .with_storage_profile(pb::CredentialInventoryStorageProfile::FullRecordLocalV1)
        .with_generation(1)
        .with_rows(vec![row; usize::from(MAX_CREDENTIAL_INVENTORY_PAGE_SIZE)]);
    let pending = pb::WalletProviderRequest::default()
        .with_contract_version(1_u32)
        .with_executor_id(1_u64)
        .with_request_id(1_u64)
        .with_request(pb::ReadInventoryPageProviderRequest::default().into());
    let wire = response(
        &pending,
        pb::WalletProviderResult {
            result: Some(page.into()),
        }
        .into(),
    )?;
    assert!(wire.len() <= MAX_INVENTORY_LIST_PROVIDER_RESPONSE_BYTES);
    let decoded = decode_inventory_list_provider_response(&wire)?;
    assert!(
        matches!(decoded.outcome.as_ref(), Some(ProviderOutcome::Result(result))
        if matches!(result.result.as_ref(), Some(ProviderResult::ReadInventoryPage(page))
            if page.rows.len() == usize::from(MAX_CREDENTIAL_INVENTORY_PAGE_SIZE)))
    );
    Ok(())
}
