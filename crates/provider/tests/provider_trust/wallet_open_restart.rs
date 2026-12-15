// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use crypto_csprng::OsSecureRandom;
use reallyme_wallet_proto_codec::convert::wallet_lifecycle_record_from_proto;
use reallyme_wallet_proto_codec::decode::{
    decode_wallet_operation_response, decode_wallet_provider_response,
};
use reallyme_wallet_proto_codec::encode::{
    encode_wallet_operation_request, encode_wallet_provider_request,
};
use reallyme_wallet_proto_codec::wallet_open::{
    decode_wallet_open_request, decode_wallet_open_response, encode_wallet_open_response,
};
use reallyme_wallet_provider::wallet_open_provider::{
    acquire_wallet_open, redeem_wallet_open, VerifiedWalletOpenHolder, WalletOpenInstallation,
    WalletOpenProviderStore, WalletOpenProviderTransaction,
};
use reallyme_wallet_provider::{
    ProviderExecutorId, WalletOpenSessionError, WALLET_PROVIDER_CONTRACT_VERSION,
};
use reallyme_wallet_types::{KeyHandleId, NonEmptyIdentifier, RecordRevision, UnixTimestamp};
use zeroize::Zeroizing;

use super::{
    asynchronous, backend, error, open_request, pb, success, Outcome, ProviderTransport, Rc,
    Reason, RefCell, Store, TestError, Transport, ATTEMPT, AUTHORIZATION, EXPIRY, HOLDER,
    INSTALLATION, NOW, WALLET,
};

const ATTEMPT_CLAIM: &str = "attempt.claim";
const GRANT_CLAIM: &str = "grant.claim";
const REPLAY_VERIFIED: &str = "replay.verified";
const CHILD_ROOT: &str = "WALLET_OPEN_RESTART_TEST_ROOT";
const CHILD_STAGE: &str = "WALLET_OPEN_RESTART_TEST_STAGE";
const MAX_FIXTURE_RESPONSE_BYTES: usize = 4_096;

// The fixture has one synthetic holder, unit, proof and grant. Independent
// host processes share the claims only. A real host must partition the
// claims by the verified unit, holder and attempt, and protect the store.
pub(super) struct DurableOpenJournal(PathBuf);

impl DurableOpenJournal {
    fn require_unused_grant(&self, wire: &[u8]) -> OpenResult<()> {
        match fs::read(self.0.join(GRANT_CLAIM)).map(Zeroizing::new) {
            Ok(consumed) if consumed.as_slice() == wire => Err(failure(Reason::Replay)),
            Ok(_) => Err(failure(Reason::Denied)),
            Err(failure) if failure.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(unavailable()),
        }
    }

    fn claim(&self, name: &str, contents: &[u8]) -> OpenResult<()> {
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.0.join(name))
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(failure(Reason::Replay));
            }
            Err(_) => return Err(unavailable()),
        };
        file.write_all(contents).map_err(|_| unavailable())?;
        file.sync_all().map_err(|_| unavailable())?;
        #[cfg(unix)]
        fs::File::open(&self.0)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| unavailable())?;
        Ok(())
    }
}

type OpenResult<T> = Result<T, WalletOpenSessionError>;

const fn failure(reason: Reason) -> WalletOpenSessionError {
    WalletOpenSessionError { reason }
}

fn unavailable() -> WalletOpenSessionError {
    failure(Reason::Unavailable)
}

pub(super) struct PendingGrant {
    executor: ProviderExecutorId,
    binding: pb::WalletOpenSessionBinding,
    capability: Zeroizing<[u8; 32]>,
}

struct HostTransaction<'a> {
    state: &'a mut Store,
    wire: &'a [u8],
}

impl WalletOpenProviderStore for HostTransaction<'_> {
    fn transact_open<T>(
        &mut self,
        operation: impl FnOnce(&mut dyn WalletOpenProviderTransaction) -> OpenResult<T>,
    ) -> OpenResult<T> {
        // This single-writer fixture syncs each journal mutation before it can
        // return. Real ports also fence authority, clock and rollback at commit.
        operation(self)
    }
}

impl WalletOpenProviderTransaction for HostTransaction<'_> {
    fn authenticate_open_holder(
        &mut self,
        wallet: &NonEmptyIdentifier,
        attempt: &[u8; 32],
        proof: &[u8],
    ) -> OpenResult<VerifiedWalletOpenHolder> {
        if !self.state.trusted_holder
            || wallet.as_str() != WALLET
            || attempt != &ATTEMPT
            || proof != AUTHORIZATION
        {
            return Err(failure(Reason::Denied));
        }
        Ok(VerifiedWalletOpenHolder {
            holder: KeyHandleId::new(HOLDER.to_owned()).map_err(|_| unavailable())?,
            authenticated_at: UnixTimestamp::from_seconds(NOW).map_err(|_| unavailable())?,
            expires_at: UnixTimestamp::from_seconds(EXPIRY).map_err(|_| unavailable())?,
        })
    }

    fn observe_open_installation(
        &mut self,
        wallet: &NonEmptyIdentifier,
        holder: &KeyHandleId,
    ) -> OpenResult<WalletOpenInstallation> {
        if !self.state.trusted_holder
            || !self.state.storage_intact
            || wallet.as_str() != WALLET
            || holder.as_str() != HOLDER
        {
            return Err(failure(Reason::Denied));
        }
        let lifecycle =
            wallet_lifecycle_record_from_proto(&self.state.lifecycle).map_err(|_| unavailable())?;
        Ok(WalletOpenInstallation {
            lifecycle_revision: RecordRevision::new(self.state.revision),
            lifecycle_state: lifecycle.state(),
            generation: Zeroizing::new(INSTALLATION),
            now: UnixTimestamp::from_seconds(self.state.now).map_err(|_| unavailable())?,
        })
    }

    fn claim_open_attempt(
        &mut self,
        executor: ProviderExecutorId,
        binding: &pb::WalletOpenSessionBinding,
        capability: &[u8; 32],
    ) -> OpenResult<()> {
        let journal = self.state.journal.as_ref().ok_or_else(unavailable)?;
        journal.claim(ATTEMPT_CLAIM, &[])?;
        self.state.durable_grant = Some(PendingGrant {
            executor,
            binding: binding.clone(),
            capability: Zeroizing::new(*capability),
        });
        Ok(())
    }

    fn consume_open_grant(
        &mut self,
        executor: ProviderExecutorId,
        binding: &pb::WalletOpenSessionBinding,
        capability: &[u8; 32],
    ) -> OpenResult<()> {
        let journal = self.state.journal.as_ref().ok_or_else(unavailable)?;
        journal.require_unused_grant(self.wire)?;
        let pending = self
            .state
            .durable_grant
            .as_ref()
            .ok_or_else(|| failure(Reason::Denied))?;
        if executor != pending.executor
            || binding != &pending.binding
            || capability != &*pending.capability
        {
            return Err(failure(Reason::Denied));
        }
        // Preserve the synthetic wire bytes for the cross-process replay.
        journal.claim(GRANT_CLAIM, self.wire)?;
        self.state.durable_grant = None;
        Ok(())
    }
}

pub(super) fn host_acquire(
    state: &mut Store,
    executor: u64,
    request: &pb::AcquireWalletOpenSessionProviderRequest,
) -> Outcome {
    match (
        NonEmptyIdentifier::new(WALLET.to_owned()),
        ProviderExecutorId::new(executor),
    ) {
        (Ok(wallet), Ok(executor)) => acquire_wallet_open(
            &mut HostTransaction { state, wire: &[] },
            &mut OsSecureRandom,
            &wallet,
            executor,
            request,
        )
        .map_or_else(
            |failure| error(failure.into()),
            |reply| success(reply.into()),
        ),
        _ => error(pb::WalletProviderErrorReason::InvalidRequest),
    }
}

pub(super) fn host_redeem(
    state: &mut Store,
    executor: u64,
    request: &pb::RedeemWalletOpenSessionProviderRequest,
    wire: &[u8],
) -> Outcome {
    match (
        NonEmptyIdentifier::new(WALLET.to_owned()),
        ProviderExecutorId::new(executor),
    ) {
        (Ok(wallet), Ok(executor)) => redeem_wallet_open(
            &mut HostTransaction { state, wire },
            &wallet,
            executor,
            request,
        )
        .map_or_else(
            |failure| error(failure.into()),
            |reply| success(reply.into()),
        ),
        _ => error(pb::WalletProviderErrorReason::InvalidRequest),
    }
}

#[derive(Debug, thiserror::Error)]
enum RestartError {
    #[error("open_fixture")]
    Fixture(#[from] TestError),
    #[error("open_restart_io")]
    Io(#[from] io::Error),
    #[error("open_restart_state")]
    State,
}

#[test]
fn rejects_open_and_grant_replay_after_provider_process_restart() -> Result<(), RestartError> {
    let root = tempfile::tempdir()?;
    run_host(root.path(), "open")?;
    assert!(root.path().join(ATTEMPT_CLAIM).is_file());
    assert!(root.path().join(GRANT_CLAIM).is_file());
    verify_restarted_host(root.path(), "replay")
}

#[test]
fn rejects_attempt_replay_after_process_exits_before_redemption() -> Result<(), RestartError> {
    let root = tempfile::tempdir()?;
    run_host(root.path(), "exit_after_acquire")?;
    assert!(root.path().join(ATTEMPT_CLAIM).is_file());
    assert!(!root.path().join(GRANT_CLAIM).exists());
    verify_restarted_host(root.path(), "replay")
}

#[test]
fn asynchronous_open_preserves_durable_replay_denial_after_restart() -> Result<(), RestartError> {
    let root = tempfile::tempdir()?;
    run_host(root.path(), "async_open")?;
    assert!(root.path().join(ATTEMPT_CLAIM).is_file());
    assert!(root.path().join(GRANT_CLAIM).is_file());
    verify_restarted_host(root.path(), "async_replay")
}

#[test]
fn asynchronous_open_cannot_restore_a_grant_after_losing_its_redemption_reply(
) -> Result<(), RestartError> {
    let root = tempfile::tempdir()?;
    run_host(root.path(), "async_lose_redemption_reply")?;
    assert!(root.path().join(ATTEMPT_CLAIM).is_file());
    assert!(root.path().join(GRANT_CLAIM).is_file());
    verify_restarted_host(root.path(), "async_replay")
}

#[test]
fn asynchronous_redemption_reauthenticates_the_holder_inside_the_protected_write(
) -> Result<(), RestartError> {
    let root = tempfile::tempdir()?;
    let mut fixture = Store::new()?;
    fixture.journal = Some(DurableOpenJournal(root.path().to_owned()));
    let state = Rc::new(RefCell::new(fixture));
    let mut host = Transport(Rc::clone(&state));
    let mut open = asynchronous::executor(41)?;
    asynchronous::send_turns(&mut open, &mut host, asynchronous::BEFORE_REDEEM)?;
    assert!(root.path().join(ATTEMPT_CLAIM).is_file());

    state.borrow_mut().trusted_holder = false;
    asynchronous::assert_error(&asynchronous::finish(&mut open, &mut host)?, Reason::Denied);
    assert!(state.borrow().durable_grant.is_some());
    assert!(!root.path().join(GRANT_CLAIM).exists());
    Ok(())
}

#[test]
fn production_policy_projects_expiry_before_creating_a_claim() -> Result<(), RestartError> {
    let root = tempfile::tempdir()?;
    let mut fixture = Store::new()?;
    fixture.now = EXPIRY;
    fixture.journal = Some(DurableOpenJournal(root.path().to_owned()));
    let provider = backend(Rc::new(RefCell::new(fixture)), 41)?;
    assert!(matches!(
        provider.open_wallet_session_v1(&open_request()?),
        Err(error) if error.reason == Reason::Expired
    ));
    assert!(!root.path().join(ATTEMPT_CLAIM).exists());
    assert!(!root.path().join(GRANT_CLAIM).exists());
    Ok(())
}

#[test]
fn host_policy_refuses_wrong_wallet_and_untrusted_holder_without_spending_the_grant(
) -> Result<(), RestartError> {
    const OTHER_WALLET: &str = "another-wallet-unit";
    let root = tempfile::tempdir()?;
    let mut fixture = Store::new()?;
    fixture.journal = Some(DurableOpenJournal(root.path().to_owned()));
    let mut acquire = pb::AcquireWalletOpenSessionProviderRequest {
        wallet_instance_id: OTHER_WALLET.into(),
        open: decode_wallet_open_request(&open_request()?)
            .map_err(|_| RestartError::State)?
            .into(),
        lifecycle_revision: pb::RecordRevision {
            value: fixture.revision,
        }
        .into(),
        observed_at: pb::UnixTimestamp { seconds: NOW }.into(),
    };
    let fixture = Rc::new(RefCell::new(fixture));
    let mut transport = Transport(Rc::clone(&fixture));
    let denied = |outcome| {
        assert!(matches!(
            &outcome,
            Outcome::Error(error)
                if error.reason.as_known() == Some(pb::WalletProviderErrorReason::Rejected)
        ));
    };

    denied(invoke_host(&mut transport, 1, acquire.clone().into())?);
    assert!(!root.path().join(ATTEMPT_CLAIM).exists());

    acquire.wallet_instance_id = WALLET.into();
    fixture.borrow_mut().trusted_holder = false;
    denied(invoke_host(&mut transport, 2, acquire.clone().into())?);
    assert!(!root.path().join(ATTEMPT_CLAIM).exists());

    fixture.borrow_mut().trusted_holder = true;
    let acquired = invoke_host(&mut transport, 3, acquire.into())?;
    let Outcome::Result(acquired) = &acquired else {
        return Err(RestartError::State);
    };
    let Some(pb::wallet_provider_result::Result::AcquireWalletOpenSession(grant)) =
        acquired.result.as_ref()
    else {
        return Err(RestartError::State);
    };
    let original = grant.binding.as_option().ok_or(RestartError::State)?;
    let mut substituted = original.clone();
    substituted.wallet_instance_id = OTHER_WALLET.into();
    let mut redeem = pb::RedeemWalletOpenSessionProviderRequest {
        binding: substituted.into(),
        capability: grant.capability.clone(),
        observed_at: pb::UnixTimestamp { seconds: NOW }.into(),
    };
    denied(invoke_host(&mut transport, 4, redeem.clone().into())?);
    assert!(!root.path().join(GRANT_CLAIM).exists());

    redeem.binding = original.clone().into();
    let redeemed = invoke_host(&mut transport, 5, redeem.into())?;
    let Outcome::Result(redeemed) = &redeemed else {
        return Err(RestartError::State);
    };
    let Some(pb::wallet_provider_result::Result::RedeemWalletOpenSession(receipt)) =
        redeemed.result.as_ref()
    else {
        return Err(RestartError::State);
    };
    assert!(receipt.binding.as_option() == Some(original));
    assert!(root.path().join(GRANT_CLAIM).is_file());
    Ok(())
}

fn invoke_host(
    transport: &mut Transport,
    request_id: u64,
    request: pb::wallet_provider_request::Request,
) -> Result<Outcome, RestartError> {
    const EXECUTOR_ID: u64 = 41;
    let wire = encode_wallet_provider_request(&pb::WalletProviderRequest {
        contract_version: WALLET_PROVIDER_CONTRACT_VERSION,
        executor_id: EXECUTOR_ID,
        request_id,
        request: Some(request),
    })
    .map_err(|_| RestartError::State)?;
    let response = transport
        .invoke(&wire, MAX_FIXTURE_RESPONSE_BYTES)
        .map_err(|_| RestartError::State)?;
    let mut response =
        decode_wallet_provider_response(&response).map_err(|_| RestartError::State)?;
    assert_eq!(response.contract_version, WALLET_PROVIDER_CONTRACT_VERSION);
    assert_eq!(response.executor_id, EXECUTOR_ID);
    assert_eq!(response.request_id, request_id);
    response.outcome.take().ok_or(RestartError::State)
}

fn verify_restarted_host(root: &Path, stage: &str) -> Result<(), RestartError> {
    run_host(root, stage)?;
    // A test filter that matches nothing also exits successfully. Require
    // evidence that the new process reached the end of its replay assertions.
    assert!(root.join(REPLAY_VERIFIED).is_file());
    Ok(())
}

#[test]
fn child_open_host() -> Result<(), RestartError> {
    let Some(stage) = std::env::var_os(CHILD_STAGE) else {
        return Ok(());
    };
    let root = PathBuf::from(std::env::var_os(CHILD_ROOT).ok_or(RestartError::State)?);
    let mut fixture = Store::new()?;
    fixture.journal = Some(DurableOpenJournal(root.clone()));
    let store = Rc::new(RefCell::new(fixture));
    let command = open_request()?;
    let executor_id = if matches!(stage.to_str(), Some("replay" | "async_replay")) {
        42
    } else {
        41
    };
    let mut provider = backend(Rc::clone(&store), executor_id)?;
    match stage.to_str() {
        Some("open") => {
            let (mut runtime, receipt) = provider
                .open_wallet_session_v1(&command)
                .map_err(|_| RestartError::State)?;
            assert_eq!(receipt.wallet_instance_id().as_str(), WALLET);
            assert_eq!(receipt.holder_key_handle_id().as_str(), HOLDER);
            assert_eq!(receipt.expires_at().as_seconds(), EXPIRY);
            let completion = pb::OpenWalletSessionResponse::from(&receipt);
            let wire = encode_wallet_open_response(&completion).map_err(|_| RestartError::State)?;
            let decoded = decode_wallet_open_response(&wire).map_err(|_| RestartError::State)?;
            let Some(pb::open_wallet_session_response::Outcome::Result(result)) =
                decoded.outcome.as_ref()
            else {
                return Err(RestartError::State);
            };
            assert_eq!(result.wallet_instance_id.as_str(), WALLET);
            assert_eq!(
                result.expires_at.as_option().map(|time| time.seconds),
                Some(EXPIRY)
            );
            let read = encode_wallet_operation_request(&pb::WalletOperationRequest {
                idempotency_key: Default::default(),
                operation: Some(
                    pb::GetWalletLifecycleRecordRequest {
                        wallet_instance_id: WALLET.into(),
                    }
                    .into(),
                ),
            })
            .map_err(|_| RestartError::State)?;
            let response = runtime
                .execute_wallet_operation_v1(&read)
                .map_err(|_| RestartError::State)?;
            let decoded =
                decode_wallet_operation_response(&response).map_err(|_| RestartError::State)?;
            let Some(pb::wallet_operation_response::Outcome::Result(result)) =
                decoded.outcome.as_ref()
            else {
                return Err(RestartError::State);
            };
            let Some(pb::wallet_operation_result::Result::GetWalletLifecycleRecord(read)) =
                result.result.as_ref()
            else {
                return Err(RestartError::State);
            };
            let lifecycle = read.record.as_option().ok_or(RestartError::State)?;
            assert_eq!(lifecycle.wallet_instance_id.as_str(), WALLET);
        }
        Some("exit_after_acquire") => {
            let _pending = provider
                .acquire_wallet_open_session_v1(&command)
                .map_err(|_| RestartError::State)?;
            // Simulate loss of the caller before it can redeem or drop the grant.
            std::process::exit(0);
        }
        Some("replay") => {
            let Err(error) = provider.open_wallet_session_v1(&command) else {
                return Err(RestartError::State);
            };
            assert_eq!(error.reason, Reason::Replay);
            let completion = pb::OpenWalletSessionResponse::from(error);
            let wire = encode_wallet_open_response(&completion).map_err(|_| RestartError::State)?;
            let decoded = decode_wallet_open_response(&wire).map_err(|_| RestartError::State)?;
            assert!(matches!(
                decoded.outcome.as_ref(),
                Some(pb::open_wallet_session_response::Outcome::Error(reason))
                    if reason.as_known() == Some(pb::WalletOpenSessionErrorReason::Replay)
            ));
            verify_spent_claim(&root, Transport(store))?;
        }
        Some("async_open") => {
            let mut open = asynchronous::executor(executor_id)?;
            asynchronous::assert_opened(&asynchronous::finish(&mut open, &mut Transport(store))?)?;
        }
        Some("async_lose_redemption_reply") => {
            let mut open = asynchronous::executor(executor_id)?;
            let mut host = Transport(store);
            asynchronous::send_turns(&mut open, &mut host, asynchronous::BEFORE_REDEEM)?;
            // The host durably redeems the grant before the caller receives anything.
            drop(asynchronous::provider_reply(&open, &mut host)?);
            assert!(open.take_response().is_none());
            std::process::exit(0);
        }
        Some("async_replay") => {
            let mut open = asynchronous::executor(executor_id)?;
            let mut host = Transport(store);
            asynchronous::assert_error(
                &asynchronous::finish(&mut open, &mut host)?,
                Reason::Replay,
            );
            verify_spent_claim(&root, host)?;
        }
        _ => return Err(RestartError::State),
    }
    Ok(())
}

fn verify_spent_claim(root: &Path, mut transport: Transport) -> Result<(), RestartError> {
    if root.join(GRANT_CLAIM).is_file() {
        let captured = Zeroizing::new(fs::read(root.join(GRANT_CLAIM))?);
        let response = transport
            .invoke(&captured, MAX_FIXTURE_RESPONSE_BYTES)
            .map_err(|_| RestartError::State)?;
        let decoded =
            decode_wallet_provider_response(&response).map_err(|_| RestartError::State)?;
        assert!(matches!(
            decoded.outcome.as_ref(),
            Some(Outcome::Error(error))
                if error.reason.as_known() == Some(pb::WalletProviderErrorReason::IdempotencyConflict)
        ));
    }
    fs::File::create_new(root.join(REPLAY_VERIFIED))?;
    Ok(())
}

fn run_host(root: &Path, stage: &str) -> Result<(), RestartError> {
    let (_, module) = module_path!().split_once("::").ok_or(RestartError::State)?;
    let status = Command::new(std::env::current_exe()?)
        .args(["--exact", &format!("{module}::child_open_host")])
        .env(CHILD_ROOT, root)
        .env(CHILD_STAGE, stage)
        .status()?;
    if !status.success() {
        return Err(RestartError::State);
    }
    Ok(())
}
