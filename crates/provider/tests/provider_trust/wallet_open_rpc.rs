// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{cell::RefCell, rc::Rc};

use reallyme_wallet_proto_codec::wallet_open::encode_wallet_open_request;
use reallyme_wallet_provider::{
    build_wallet_open_provider_descriptor, validate_provider_descriptor,
    ProviderContractErrorReason, WalletOpenSessionErrorReason as Reason,
};

use super::{
    active_record, decode_wallet_provider_request, encode_wallet_provider_response, error, id, pb,
    rejected, success, wallet_lifecycle_record_to_proto, ProviderExecutorId,
    ProviderInvocationMode, ProviderTransport, ProviderTransportResult,
    SynchronousProtobufProviderBackend, TestError, Zeroizing,
};
use reallyme_wallet_provider::{ProviderTransportError, ProviderTransportErrorReason};

#[path = "wallet_open_async.rs"]
mod asynchronous;
#[path = "wallet_open_restart.rs"]
mod restart;

const WALLET: &str = "wallet-unit-1";
const HOLDER: &str = "holder-key-a";
const ATTEMPT: [u8; 32] = [1; 32];
const TOKEN: [u8; 32] = [2; 32];
const INSTALLATION: [u8; 32] = [3; 32];
const AUTHORIZATION: &[u8] = b"synthetic-open-proof";
const NOW: i64 = 105;
const EXPIRY: i64 = 110;

struct Store {
    now: i64,
    lifecycle: pb::WalletLifecycleRecord,
    revision: u64,
    assert_wrong_unit: bool,
    trusted_holder: bool,
    storage_intact: bool,
    attempt_consumed: bool,
    pending: Option<(u64, pb::WalletOpenSessionBinding)>,
    journal: Option<restart::DurableOpenJournal>,
    durable_grant: Option<restart::PendingGrant>,
    open_fault: Option<OpenFault>,
}

#[derive(Clone, Copy)]
enum OpenFault {
    JournalUnavailable,
    TransportUnavailable,
    UncorrelatedError,
}

struct Transport(Rc<RefCell<Store>>);
type Outcome = pb::wallet_provider_response::Outcome;

impl Store {
    fn new() -> Result<Self, TestError> {
        Ok(Self {
            now: NOW,
            lifecycle: wallet_lifecycle_record_to_proto(&active_record()?),
            revision: 3,
            assert_wrong_unit: false,
            trusted_holder: true,
            storage_intact: true,
            attempt_consumed: false,
            pending: None,
            journal: None,
            durable_grant: None,
            open_fault: None,
        })
    }

    fn acquire(
        &mut self,
        executor: u64,
        request: &pb::AcquireWalletOpenSessionProviderRequest,
    ) -> Outcome {
        let Some(open) = request.open.as_option() else {
            return denied();
        };
        if !self.trusted_holder
            || !self.storage_intact
            || self.now >= EXPIRY
            || request.wallet_instance_id.as_str() != WALLET
            || request.lifecycle_revision.as_option().map(|r| r.value) != Some(self.revision)
            || !request
                .observed_at
                .as_option()
                .is_some_and(|t| t.seconds == self.now)
            || open.attempt_id.as_slice() != ATTEMPT
            || open.holder_authorization.as_slice() != AUTHORIZATION
        {
            return denied();
        }
        if self.attempt_consumed {
            return replay();
        }
        self.attempt_consumed = true;
        let binding = pb::WalletOpenSessionBinding {
            wallet_instance_id: if self.assert_wrong_unit {
                "other-wallet"
            } else {
                WALLET
            }
            .into(),
            holder_key_handle_id: HOLDER.into(),
            attempt_id: ATTEMPT.to_vec().into(),
            lifecycle_revision: pb::RecordRevision {
                value: self.revision,
            }
            .into(),
            installation_generation: INSTALLATION.to_vec().into(),
            authenticated_at: time(NOW).into(),
            expires_at: time(EXPIRY).into(),
        };
        self.pending = Some((executor, binding.clone()));
        success(
            pb::AcquireWalletOpenSessionProviderResponse {
                binding: binding.into(),
                capability: TOKEN.to_vec().into(),
            }
            .into(),
        )
    }

    fn redeem(
        &mut self,
        executor: u64,
        request: &pb::RedeemWalletOpenSessionProviderRequest,
    ) -> Outcome {
        if !self.trusted_holder || !self.storage_intact || self.now >= EXPIRY {
            return denied();
        }
        let Some((expected_executor, grant)) = self.pending.as_ref() else {
            return denied();
        };
        if executor != *expected_executor
            || grant.lifecycle_revision.as_option().map(|r| r.value) != Some(self.revision)
            || request.binding.as_option() != Some(grant)
            || request.capability.as_slice() != TOKEN
            || !request
                .observed_at
                .as_option()
                .is_some_and(|t| t.seconds == self.now)
        {
            return denied();
        }
        match self.pending.take() {
            Some((_, binding)) => success(
                pb::RedeemWalletOpenSessionProviderResponse {
                    binding: binding.into(),
                }
                .into(),
            ),
            None => replay(),
        }
    }
}

fn time(seconds: i64) -> pb::UnixTimestamp {
    pb::UnixTimestamp { seconds }
}

fn denied() -> Outcome {
    error(pb::WalletProviderErrorReason::WALLET_PROVIDER_ERROR_REASON_REJECTED)
}

fn replay() -> Outcome {
    error(pb::WalletProviderErrorReason::WALLET_PROVIDER_ERROR_REASON_IDEMPOTENCY_CONFLICT)
}

impl ProviderTransport for Transport {
    fn invoke(
        &mut self,
        request: &[u8],
        max_response_bytes: usize,
    ) -> ProviderTransportResult<Zeroizing<Vec<u8>>> {
        use pb::wallet_provider_request::Request;
        let wire = request;
        let request = decode_wallet_provider_request(wire).map_err(|_| rejected())?;
        let mut store = self.0.borrow_mut();
        let mut response_request_id = request.request_id;
        let outcome = match request.request.as_ref() {
            Some(Request::ReadTrustedTime(_)) => success(
                pb::ReadTrustedTimeProviderResponse {
                    observed_at: time(store.now).into(),
                }
                .into(),
            ),
            Some(Request::GetWalletLifecycle(get)) if get.wallet_instance_id.as_str() == WALLET => {
                success(
                    pb::GetWalletLifecycleProviderResponse {
                        record: store.lifecycle.clone().into(),
                        revision: pb::RecordRevision {
                            value: store.revision,
                        }
                        .into(),
                    }
                    .into(),
                )
            }
            Some(Request::AcquireWalletOpenSession(open)) => {
                match store.open_fault {
                    Some(OpenFault::JournalUnavailable) => {
                        error(pb::WalletProviderErrorReason::Unavailable)
                    }
                    Some(OpenFault::UncorrelatedError) => {
                        // A conflict for a different request cannot prove this attempt was spent.
                        response_request_id = 0;
                        replay()
                    }
                    Some(OpenFault::TransportUnavailable) => {
                        return Err(ProviderTransportError::new(
                            ProviderTransportErrorReason::Unavailable,
                        ));
                    }
                    None if store.journal.is_some() => {
                        restart::host_acquire(&mut store, request.executor_id, open)
                    }
                    None => store.acquire(request.executor_id, open),
                }
            }
            Some(Request::RedeemWalletOpenSession(redeem)) if store.journal.is_some() => {
                restart::host_redeem(&mut store, request.executor_id, redeem, wire)
            }
            Some(Request::RedeemWalletOpenSession(redeem)) => {
                store.redeem(request.executor_id, redeem)
            }
            _ => denied(),
        };
        let response = pb::WalletProviderResponse {
            contract_version: request.contract_version,
            executor_id: request.executor_id,
            request_id: response_request_id,
            outcome: Some(outcome),
        };
        let bytes = encode_wallet_provider_response(&response).map_err(|_| rejected())?;
        if bytes.len() > max_response_bytes {
            return Err(rejected());
        }
        Ok(bytes)
    }
}

fn open_request() -> Result<Zeroizing<Vec<u8>>, TestError> {
    encode_wallet_open_request(&pb::OpenWalletSessionRequest {
        attempt_id: ATTEMPT.to_vec().into(),
        holder_authorization: AUTHORIZATION.to_vec().into(),
    })
    .map_err(|_| TestError::UnexpectedResult)
}

fn backend(
    store: Rc<RefCell<Store>>,
    executor: u64,
) -> Result<SynchronousProtobufProviderBackend<Transport>, TestError> {
    Ok(SynchronousProtobufProviderBackend::new_for_wallet(
        Transport(store),
        &build_wallet_open_provider_descriptor(),
        ProviderExecutorId::new(executor)?,
        id(WALLET)?,
    )?)
}

#[test]
fn open_is_bound_to_holder_and_wallet_and_cannot_be_replayed_after_reconstruction(
) -> Result<(), TestError> {
    let store = Rc::new(RefCell::new(Store::new()?));
    let mut first = backend(Rc::clone(&store), 41)?;
    let command = open_request()?;
    let pending = first
        .acquire_wallet_open_session_v1(&command)
        .map_err(|_| TestError::UnexpectedResult)?;
    let receipt = pending.redeem().map_err(|_| TestError::UnexpectedResult)?;
    assert_eq!(receipt.wallet_instance_id().as_str(), WALLET);
    assert_eq!(receipt.holder_key_handle_id().as_str(), HOLDER);
    assert_eq!(receipt.expires_at().as_seconds(), EXPIRY);
    assert!(store.borrow().pending.is_none());
    let mut reinstalled = backend(Rc::clone(&store), 42)?;
    assert!(
        matches!(reinstalled.acquire_wallet_open_session_v1(&command), Err(error) if error.reason == Reason::Replay)
    );
    Ok(())
}

#[test]
fn open_refuses_wrong_unit_untrusted_holder_and_storage_integrity_failure() -> Result<(), TestError>
{
    let command = open_request()?;
    for (trusted_holder, storage_intact, wrong_unit, expected) in [
        (false, true, false, Reason::Denied),
        (true, false, false, Reason::Denied),
        (true, true, true, Reason::InvalidProviderResponse),
    ] {
        let mut state = Store::new()?;
        state.trusted_holder = trusted_holder;
        state.storage_intact = storage_intact;
        state.assert_wrong_unit = wrong_unit;
        let store = Rc::new(RefCell::new(state));
        let backend = backend(Rc::clone(&store), 41)?;
        assert!(
            matches!(backend.open_wallet_session_v1(&command), Err(error) if error.reason == expected)
        );
    }
    Ok(())
}

#[test]
fn open_distinguishes_unavailable_storage_from_uncorrelated_replay() -> Result<(), TestError> {
    let command = open_request()?;
    for (fault, expected) in [
        (OpenFault::JournalUnavailable, Reason::Unavailable),
        (OpenFault::TransportUnavailable, Reason::Unavailable),
        (
            OpenFault::UncorrelatedError,
            Reason::InvalidProviderResponse,
        ),
    ] {
        let mut fixture = Store::new()?;
        fixture.open_fault = Some(fault);
        let store = Rc::new(RefCell::new(fixture));
        assert!(matches!(
            backend(store, 41)?.open_wallet_session_v1(&command),
            Err(error) if error.reason == expected
        ));
    }
    Ok(())
}

#[test]
fn redemption_refuses_expiry_revision_change_and_holder_revocation() -> Result<(), TestError> {
    let command = open_request()?;
    for (now, revision, trusted_holder, storage_intact, expected) in [
        (EXPIRY, 3, true, true, Reason::Expired),
        (NOW, 4, true, true, Reason::Denied),
        (NOW, 3, false, true, Reason::Denied),
        (NOW, 3, true, false, Reason::Denied),
    ] {
        let store = Rc::new(RefCell::new(Store::new()?));
        let mut backend = backend(Rc::clone(&store), 41)?;
        let pending = backend
            .acquire_wallet_open_session_v1(&command)
            .map_err(|_| TestError::UnexpectedResult)?;
        {
            let mut state = store.borrow_mut();
            state.now = now;
            state.revision = revision;
            state.trusted_holder = trusted_holder;
            state.storage_intact = storage_intact;
        }
        assert!(matches!(pending.redeem(), Err(error) if error.reason == expected));
    }
    Ok(())
}

#[test]
fn open_requires_both_opt_in_provider_methods() {
    let mut descriptor = build_wallet_open_provider_descriptor();
    let remaining: Vec<_> = descriptor
        .capabilities
        .iter()
        .copied()
        .filter(|capability| {
            capability.as_known() != Some(pb::WalletProviderCapability::RedeemWalletOpenSession)
        })
        .collect();
    descriptor.capabilities = remaining.into();
    assert!(matches!(
        validate_provider_descriptor(&descriptor, ProviderInvocationMode::SynchronousNative),
        Err(error) if error.reason == ProviderContractErrorReason::CapabilityMissing
    ));
}

#[test]
fn open_does_not_consume_an_attempt_for_an_inactive_wallet() -> Result<(), TestError> {
    let mut fixture = Store::new()?;
    let unprovisioned = super::lifecycle::new_wallet_lifecycle(id(WALLET)?, super::at(1)?);
    fixture.lifecycle = wallet_lifecycle_record_to_proto(&unprovisioned);
    let store = Rc::new(RefCell::new(fixture));
    let mut backend = backend(Rc::clone(&store), 41)?;
    assert!(matches!(
        backend.acquire_wallet_open_session_v1(&open_request()?),
        Err(error) if error.reason == Reason::Denied
    ));
    assert!(!store.borrow().attempt_consumed);
    Ok(())
}

#[test]
fn generated_open_request_has_a_bounded_wire_contract() -> Result<(), TestError> {
    use reallyme_wallet_proto_codec::wallet_open::{
        decode_wallet_open_request, MAX_WALLET_OPEN_AUTHORIZATION_BYTES,
    };
    use reallyme_wallet_proto_codec::ProtoErrorReason;

    let bytes = open_request()?;
    let mut expected = vec![0x0a, 0x20];
    expected.extend_from_slice(&ATTEMPT);
    expected.extend_from_slice(b"\x12\x14synthetic-open-proof");
    assert_eq!(bytes.as_slice(), expected);
    let decoded = decode_wallet_open_request(&bytes).map_err(|_| TestError::UnexpectedResult)?;
    assert_eq!(decoded.attempt_id.as_slice(), &ATTEMPT);
    assert_eq!(decoded.holder_authorization.as_slice(), AUTHORIZATION);
    let oversized = pb::OpenWalletSessionRequest {
        attempt_id: ATTEMPT.to_vec().into(),
        holder_authorization: vec![7; MAX_WALLET_OPEN_AUTHORIZATION_BYTES + 1].into(),
    };
    assert!(
        matches!(encode_wallet_open_request(&oversized), Err(error) if error.reason == ProtoErrorReason::InvalidDto)
    );
    assert!(decode_wallet_open_request(&[0x0a, 0x20, 0x01]).is_err());
    Ok(())
}
