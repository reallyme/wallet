// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_wallet_proto_codec::decode::decode_wallet_provider_response;
use reallyme_wallet_proto_codec::wallet_open::decode_wallet_open_response;
use reallyme_wallet_provider::{
    build_async_wallet_open_provider_descriptor, build_provider_descriptor,
    WalletOpenSessionExecutor,
};

use super::{
    active_record, build_wallet_open_provider_descriptor, decode_wallet_provider_request,
    encode_wallet_provider_response, id, open_request, pb, wallet_lifecycle_record_to_proto,
    ProviderExecutorId, ProviderInvocationMode, ProviderTransport, Rc, Reason, RefCell, Store,
    TestError, Transport, Zeroizing, EXPIRY, NOW, WALLET,
};
use pb::open_wallet_session_response::Outcome;
use pb::wallet_provider_response::Outcome as ProviderOutcome;
use pb::wallet_provider_result::Result as ProviderResult;

const THROUGH_ACQUIRE: usize = 3;
pub(super) const BEFORE_REDEEM: usize = 5;
const THROUGH_REDEEM: usize = 6;
const OPEN_TURNS: usize = 8;

pub(super) fn executor(executor_id: u64) -> Result<WalletOpenSessionExecutor, TestError> {
    WalletOpenSessionExecutor::new(
        &build_async_wallet_open_provider_descriptor(),
        ProviderExecutorId::new(executor_id)?,
        id(WALLET)?,
        &open_request()?,
    )
    .map_err(|_| TestError::UnexpectedResult)
}

pub(super) fn provider_reply(
    executor: &WalletOpenSessionExecutor,
    transport: &mut Transport,
) -> Result<Zeroizing<Vec<u8>>, TestError> {
    let wire = executor
        .provider_request()
        .ok_or(TestError::UnexpectedResult)?;
    transport
        .invoke(wire, executor.max_provider_response_bytes())
        .map_err(|_| TestError::UnexpectedResult)
}

pub(super) fn send_turns(
    executor: &mut WalletOpenSessionExecutor,
    transport: &mut Transport,
    count: usize,
) -> Result<(), TestError> {
    for _ in 0..count {
        let reply = provider_reply(executor, transport)?;
        executor
            .provide_response(&reply)
            .map_err(|_| TestError::UnexpectedResult)?;
    }
    Ok(())
}

fn completed(
    executor: &mut WalletOpenSessionExecutor,
) -> Result<pb::OpenWalletSessionResponse, TestError> {
    assert!(executor.provider_request().is_none());
    let wire = executor
        .take_response()
        .ok_or(TestError::UnexpectedResult)?;
    assert!(executor.take_response().is_none());
    decode_wallet_open_response(&wire).map_err(|_| TestError::UnexpectedResult)
}

pub(super) fn finish(
    executor: &mut WalletOpenSessionExecutor,
    transport: &mut Transport,
) -> Result<pb::OpenWalletSessionResponse, TestError> {
    for _ in 0..OPEN_TURNS {
        if executor.provider_request().is_none() {
            break;
        }
        send_turns(executor, transport, 1)?;
    }
    completed(executor)
}

pub(super) fn assert_opened(response: &pb::OpenWalletSessionResponse) -> Result<(), TestError> {
    let Some(Outcome::Result(result)) = response.outcome.as_ref() else {
        return Err(TestError::UnexpectedResult);
    };
    assert_eq!(result.wallet_instance_id.as_str(), WALLET);
    assert_eq!(
        result.expires_at.as_option().map(|time| time.seconds),
        Some(EXPIRY)
    );
    Ok(())
}

pub(super) fn assert_error(response: &pb::OpenWalletSessionResponse, reason: Reason) {
    let actual = match response.outcome.as_ref() {
        Some(Outcome::Error(error)) => error.as_known(),
        _ => None,
    };
    assert_eq!(actual, Some(reason.into()));
}

#[test]
fn asynchronous_open_releases_metadata_after_eight_correlated_turns() -> Result<(), TestError> {
    use pb::wallet_provider_request::Request;

    let store = Rc::new(RefCell::new(Store::new()?));
    let mut transport = Transport(Rc::clone(&store));
    let mut open = executor(41)?;
    for request_id in 1..=8 {
        assert!(open.take_response().is_none());
        let wire = open.provider_request().ok_or(TestError::UnexpectedResult)?;
        let request =
            decode_wallet_provider_request(wire).map_err(|_| TestError::UnexpectedResult)?;
        assert_eq!(request.executor_id, 41);
        assert_eq!(request.request_id, request_id);
        assert!(matches!(
            (request_id, request.request.as_ref()),
            (1 | 4 | 7, Some(Request::GetWalletLifecycle(_)))
                | (2 | 5 | 8, Some(Request::ReadTrustedTime(_)))
                | (3, Some(Request::AcquireWalletOpenSession(_)))
                | (6, Some(Request::RedeemWalletOpenSession(_)))
        ));
        send_turns(&mut open, &mut transport, 1)?;
    }
    assert_opened(&completed(&mut open)?)?;
    assert!(store.borrow().attempt_consumed);
    assert!(store.borrow().pending.is_none());
    assert!(
        matches!(open.provide_response(&[]), Err(error) if error.reason == Reason::InvalidProviderResponse)
    );
    Ok(())
}

#[test]
fn asynchronous_open_rejects_wrong_mode_missing_capability_and_invalid_input(
) -> Result<(), TestError> {
    let request = open_request()?;
    let mut one_capability = build_async_wallet_open_provider_descriptor();
    let retained: Vec<_> = one_capability
        .capabilities
        .iter()
        .copied()
        .filter(|capability| {
            capability.as_known() != Some(pb::WalletProviderCapability::RedeemWalletOpenSession)
        })
        .collect();
    one_capability.capabilities = retained.into();
    for descriptor in [
        build_wallet_open_provider_descriptor(),
        build_provider_descriptor(ProviderInvocationMode::AsynchronousHost),
        one_capability,
    ] {
        assert!(matches!(
            WalletOpenSessionExecutor::new(&descriptor, ProviderExecutorId::new(41)?, id(WALLET)?, &request),
            Err(error) if error.reason == Reason::Unsupported
        ));
    }
    assert!(matches!(
        WalletOpenSessionExecutor::new(
            &build_async_wallet_open_provider_descriptor(), ProviderExecutorId::new(41)?, id(WALLET)?, &[]
        ),
        Err(error) if error.reason == Reason::InvalidRequest
    ));
    Ok(())
}

#[test]
fn asynchronous_open_rechecks_lifecycle_and_time_around_redemption() -> Result<(), TestError> {
    use super::super::{lifecycle, suspension, ACTIVATED_AT};

    let suspended = suspension()?;
    let suspended = lifecycle::apply_wallet_lifecycle_event(
        active_record()?,
        suspended.event,
        suspended.occurred_at,
        Some(&suspended),
    )?;
    for turns in [THROUGH_ACQUIRE, THROUGH_REDEEM] {
        for reason in [Reason::Denied, Reason::Expired, Reason::Unavailable] {
            let store = Rc::new(RefCell::new(Store::new()?));
            let mut transport = Transport(Rc::clone(&store));
            let mut open = executor(41)?;
            send_turns(&mut open, &mut transport, turns)?;
            {
                let mut state = store.borrow_mut();
                match reason {
                    Reason::Denied => {
                        state.lifecycle = wallet_lifecycle_record_to_proto(&suspended)
                    }
                    Reason::Expired => state.now = EXPIRY,
                    Reason::Unavailable => {
                        state.now = if turns == THROUGH_REDEEM {
                            NOW - 1
                        } else {
                            ACTIVATED_AT - 1
                        };
                    }
                    _ => return Err(TestError::UnexpectedResult),
                }
            }
            assert_error(&finish(&mut open, &mut transport)?, reason);
            assert_eq!(store.borrow().pending.is_none(), turns == THROUGH_REDEEM);
        }
    }
    Ok(())
}

#[test]
fn asynchronous_open_denies_revision_change_and_current_holder_revocation() -> Result<(), TestError>
{
    for revoke_holder in [false, true] {
        let store = Rc::new(RefCell::new(Store::new()?));
        let mut transport = Transport(Rc::clone(&store));
        let mut open = executor(41)?;
        let turns = if revoke_holder {
            BEFORE_REDEEM
        } else {
            THROUGH_ACQUIRE
        };
        send_turns(&mut open, &mut transport, turns)?;
        if revoke_holder {
            store.borrow_mut().trusted_holder = false;
        } else {
            store.borrow_mut().revision = 4;
        }
        assert_error(&finish(&mut open, &mut transport)?, Reason::Denied);
        assert!(store.borrow().pending.is_some());
    }
    Ok(())
}

#[test]
fn asynchronous_open_terminates_on_stale_or_oversized_response() -> Result<(), TestError> {
    let store = Rc::new(RefCell::new(Store::new()?));
    let mut transport = Transport(Rc::clone(&store));
    let mut open = executor(41)?;
    let stale = provider_reply(&open, &mut transport)?;
    open.provide_response(&stale)
        .map_err(|_| TestError::UnexpectedResult)?;
    open.provide_response(&stale)
        .map_err(|_| TestError::UnexpectedResult)?;
    assert_error(&completed(&mut open)?, Reason::InvalidProviderResponse);
    assert!(!store.borrow().attempt_consumed);

    let mut open = executor(42)?;
    let oversize = vec![
        0;
        open.max_provider_response_bytes()
            .checked_add(1)
            .ok_or(TestError::UnexpectedResult)?
    ];
    open.provide_response(&oversize)
        .map_err(|_| TestError::UnexpectedResult)?;
    assert_error(&completed(&mut open)?, Reason::InvalidProviderResponse);
    Ok(())
}

#[test]
fn asynchronous_open_rejects_foreign_grant_and_altered_redemption_binding() -> Result<(), TestError>
{
    let mut state = Store::new()?;
    state.assert_wrong_unit = true;
    let store = Rc::new(RefCell::new(state));
    let mut transport = Transport(Rc::clone(&store));
    assert_error(
        &finish(&mut executor(41)?, &mut transport)?,
        Reason::InvalidProviderResponse,
    );
    assert!(store.borrow().pending.is_some());

    let mut transport = Transport(Rc::new(RefCell::new(Store::new()?)));
    let mut open = executor(42)?;
    send_turns(&mut open, &mut transport, BEFORE_REDEEM)?;
    let wire = provider_reply(&open, &mut transport)?;
    let mut response =
        decode_wallet_provider_response(&wire).map_err(|_| TestError::UnexpectedResult)?;
    let Some(ProviderOutcome::Result(result)) = response.outcome.as_mut() else {
        return Err(TestError::UnexpectedResult);
    };
    let Some(ProviderResult::RedeemWalletOpenSession(result)) = result.result.as_mut() else {
        return Err(TestError::UnexpectedResult);
    };
    let mut binding = result.binding.take().ok_or(TestError::UnexpectedResult)?;
    binding.holder_key_handle_id = "substituted-holder".into();
    result.binding = binding.into();
    let mutated =
        encode_wallet_provider_response(&response).map_err(|_| TestError::UnexpectedResult)?;
    open.provide_response(&mutated)
        .map_err(|_| TestError::UnexpectedResult)?;
    assert_error(&completed(&mut open)?, Reason::InvalidProviderResponse);
    Ok(())
}
