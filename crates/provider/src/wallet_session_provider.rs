// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Host-side control and use fence for the exact redeemed Wallet open attempt.

use crypto_core::RngOutputKind;
use crypto_csprng::{generate_bytes, SecureRandom};
use reallyme_wallet_lifecycle::WalletLifecycleState;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::convert::{unix_timestamp_from_proto, unix_timestamp_to_proto};
use reallyme_wallet_proto_codec::wallet_open::WALLET_OPEN_BINDING_BYTES;
use reallyme_wallet_proto_codec::wallet_session::{
    decode_wallet_session_transition_request, encode_wallet_session_transition_response,
    validate_wallet_managed_session_binding, validate_wallet_managed_session_record,
};
use reallyme_wallet_proto_codec::ProtoResult;
use reallyme_wallet_types::{KeyHandleId, RecordRevision, UnixTimestamp};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::open_wallet_session::MAX_OPEN_LIFETIME_SECONDS;
use crate::provider_call_support::revision_to_proto;
use crate::wallet_open_provider::WalletOpenInstallation;
use pb::wallet_session_transition_request::Action;
use pb::wallet_session_transition_response::Outcome;
use pb::{WalletSessionErrorReason as Reason, WalletSessionState as State};

const INITIAL_REVISION: u64 = 1;

/// A protected Wallet session result with a stable typed error.
pub type WalletSessionResult<T> = Result<T, WalletSessionError>;

/// Failure from the selected Wallet session's control or use boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("wallet session operation failed")]
pub struct WalletSessionError {
    /// Generated reason with no holder, proof, or session data.
    pub reason: Reason,
}

/// Verified fresh authorization specifically for the locked session revision.
#[derive(ZeroizeOnDrop)]
pub struct VerifiedWalletUnlockHolder {
    /// Key handle independently authenticated by the holder verifier.
    pub holder: KeyHandleId,
    /// Trusted time of authentication under the exact unlock challenge.
    pub authenticated_at: UnixTimestamp,
    /// Exclusive deadline on this proof.
    pub expires_at: UnixTimestamp,
}

/// Protected operations for one authenticated host session.
pub trait WalletSessionTransaction {
    /// Reauthenticate the current holder and resolve the exact installation
    /// under the bound Wallet Instance, lifecycle, and rollback protection.
    /// This check grants no credential, signing, or disclosure authority.
    fn observe_installation(
        &mut self,
        binding: &pb::WalletOpenSessionBinding,
    ) -> WalletSessionResult<WalletOpenInstallation>;

    /// Recover state only for an exact, durably redeemed open. A missing,
    /// unredeemed, or expired attempt must never initialize state here.
    fn read_redeemed_session(
        &mut self,
        binding: &pb::WalletOpenSessionBinding,
    ) -> WalletSessionResult<Option<pb::WalletManagedSessionRecord>>;

    /// Authenticate the proof's unlock purpose, full redeemed binding, exact
    /// locked revision and challenge. The holder comes from verified evidence.
    fn authenticate_unlock_holder(
        &mut self,
        locked: &pb::WalletManagedSessionRecord,
        proof: &[u8],
    ) -> WalletSessionResult<VerifiedWalletUnlockHolder>;

    /// Compare the full protected prior record and stage the replacement. A
    /// CAS or fence failure must leave the original session and challenge live.
    fn replace_session(
        &mut self,
        expected: &pb::WalletManagedSessionRecord,
        replacement: &pb::WalletManagedSessionRecord,
    ) -> WalletSessionResult<()>;
}

/// Rollback-protected storage for a host that supports Wallet session control.
pub trait WalletSessionStore {
    /// Serialize by the full redeemed scope. Hold current holder, installation,
    /// lifecycle, trusted expiry and session revision through durable commit or
    /// protected result release. Recheck an unlock proof at the commit boundary.
    /// Drop staged mutations on failure. For a protected effect, hold the same
    /// fence through its first write. Later reads must recover any durable
    /// transition even if delivery of its result was uncertain.
    fn transact_wallet_session<T>(
        &mut self,
        binding: &pb::WalletOpenSessionBinding,
        operation: impl FnOnce(&mut dyn WalletSessionTransaction) -> WalletSessionResult<T>,
    ) -> WalletSessionResult<T>;
}

/// Build the initial record for a store opting into session control. Persist
/// it only atomically with consumption of the matching protected open grant.
pub fn initial_redeemed_wallet_session_record(
    binding: &pb::WalletOpenSessionBinding,
    redeemed_at: UnixTimestamp,
) -> WalletSessionResult<pb::WalletManagedSessionRecord> {
    validate_wallet_managed_session_binding(binding)
        .map_err(|_| failure(Reason::InvalidRequest))?;
    check_open_time(binding, redeemed_at)?;
    Ok(pb::WalletManagedSessionRecord::default()
        .with_binding(binding.clone())
        .with_snapshot(snapshot(State::Active, INITIAL_REVISION, redeemed_at)))
}

/// Inspect current control metadata under the exact original holder scope.
/// This permits recovery of a committed lock challenge or terminal close.
pub fn inspect_wallet_session(
    store: &mut impl WalletSessionStore,
    binding: &pb::WalletOpenSessionBinding,
) -> WalletSessionResult<pb::WalletSessionSnapshot> {
    with_current(store, binding, |_, current, _| {
        Ok(read_snapshot(&current)?.clone())
    })
}

/// Decode and execute a control request for the redeemed host-selected open.
/// Once locked, only fresh holder authentication for the current challenge can
/// restore use. Close has no inverse. Every mutation advances the revision.
pub fn execute_wallet_session_transition_v1(
    store: &mut impl WalletSessionStore,
    random: &mut impl SecureRandom,
    binding: &pb::WalletOpenSessionBinding,
    wire: &[u8],
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    let result = decode_wallet_session_transition_request(wire)
        .map_err(|_| failure(Reason::InvalidRequest))
        .and_then(|request| {
            let action = request
                .action
                .as_ref()
                .ok_or(failure(Reason::InvalidRequest))?;
            with_current(store, binding, |transaction, current, now| {
                let next = transition(transaction, random, binding, &current, action, now)?;
                let response = encode_wallet_session_transition_response(
                    &pb::WalletSessionTransitionResponse::default()
                        .with_outcome(Outcome::from(read_snapshot(&next)?.clone())),
                )
                .map_err(|_| failure(Reason::Unavailable))?;
                transaction.replace_session(&current, &next)?;
                Ok(response)
            })
        });
    match result {
        Ok(response) => Ok(response),
        Err(error) => encode_wallet_session_transition_response(
            &pb::WalletSessionTransitionResponse::default()
                .with_outcome(Outcome::Error(error.reason.into())),
        ),
    }
}

/// Require the same active revision that admitted the protected operation.
/// The callback releases its result or performs its first write synchronously
/// within the protected fence, with its own current operation authority.
/// Acquire the session fence before independent operation locks. When the
/// operation uses the same store, share its transaction instead of reentering it.
pub fn with_active_wallet_session<T>(
    store: &mut impl WalletSessionStore,
    binding: &pb::WalletOpenSessionBinding,
    expected_revision: RecordRevision,
    operation: impl FnOnce() -> WalletSessionResult<T>,
) -> WalletSessionResult<T> {
    validate_active_input(binding, expected_revision)?;
    store.transact_wallet_session(binding, |transaction| {
        require_active(transaction, binding, expected_revision)?;
        operation()
    })
}

/// Gate an operation that shares the host's existing protected transaction.
/// The caller holds the same session and authority fences through durable
/// commit or result release as required by `WalletSessionStore`. The callback
/// uses that transaction for its operation without acquiring the store again.
pub fn with_active_wallet_session_in_transaction<
    T,
    Transaction: WalletSessionTransaction + ?Sized,
>(
    transaction: &mut Transaction,
    binding: &pb::WalletOpenSessionBinding,
    expected_revision: RecordRevision,
    operation: impl FnOnce(&mut Transaction) -> WalletSessionResult<T>,
) -> WalletSessionResult<T> {
    validate_active_input(binding, expected_revision)?;
    require_active(transaction, binding, expected_revision)?;
    operation(transaction)
}

fn validate_active_input(
    binding: &pb::WalletOpenSessionBinding,
    expected_revision: RecordRevision,
) -> WalletSessionResult<()> {
    if expected_revision.value() == 0 {
        return Err(failure(Reason::InvalidRequest));
    }
    validate_wallet_managed_session_binding(binding).map_err(|_| failure(Reason::InvalidRequest))
}

pub(crate) fn require_active(
    transaction: &mut (impl WalletSessionTransaction + ?Sized),
    binding: &pb::WalletOpenSessionBinding,
    expected_revision: RecordRevision,
) -> WalletSessionResult<UnixTimestamp> {
    let (current, observed) = read_current(transaction, binding)?;
    let current = read_snapshot(&current)?;
    match state(current)? {
        State::Locked => return Err(failure(Reason::Locked)),
        State::Closed => return Err(failure(Reason::Closed)),
        State::Active => check_revision(current, expected_revision.value())?,
        State::Unspecified => return Err(failure(Reason::Unavailable)),
    }
    let current_time = observe_live(transaction, binding)?;
    if current_time < observed {
        return Err(failure(Reason::Unavailable));
    }
    Ok(current_time)
}

fn with_current<T>(
    store: &mut impl WalletSessionStore,
    binding: &pb::WalletOpenSessionBinding,
    operation: impl FnOnce(
        &mut dyn WalletSessionTransaction,
        pb::WalletManagedSessionRecord,
        UnixTimestamp,
    ) -> WalletSessionResult<T>,
) -> WalletSessionResult<T> {
    validate_wallet_managed_session_binding(binding)
        .map_err(|_| failure(Reason::InvalidRequest))?;
    store.transact_wallet_session(binding, |transaction| {
        let (record, now) = read_current(transaction, binding)?;
        operation(transaction, record, now)
    })
}

fn read_current(
    transaction: &mut (impl WalletSessionTransaction + ?Sized),
    binding: &pb::WalletOpenSessionBinding,
) -> WalletSessionResult<(pb::WalletManagedSessionRecord, UnixTimestamp)> {
    let now = observe_live(transaction, binding)?;
    let record = transaction
        .read_redeemed_session(binding)?
        .ok_or(failure(Reason::Denied))?;
    validate_wallet_managed_session_record(&record).map_err(|_| failure(Reason::Unavailable))?;
    if record.binding.as_option() != Some(binding) {
        return Err(failure(Reason::Denied));
    }
    if now < timestamp(read_snapshot(&record)?.changed_at.as_option())? {
        return Err(failure(Reason::Unavailable));
    }
    Ok((record, now))
}

fn observe_live(
    transaction: &mut (impl WalletSessionTransaction + ?Sized),
    binding: &pb::WalletOpenSessionBinding,
) -> WalletSessionResult<UnixTimestamp> {
    let installation = transaction.observe_installation(binding)?;
    let expected = binding
        .lifecycle_revision
        .as_option()
        .ok_or(failure(Reason::InvalidRequest))?;
    if installation.lifecycle_state != WalletLifecycleState::Active
        || installation.lifecycle_revision.value() != expected.value
        || installation.generation.as_slice() != binding.installation_generation.as_slice()
    {
        return Err(failure(Reason::Denied));
    }
    check_open_time(binding, installation.now)?;
    Ok(installation.now)
}

fn transition(
    transaction: &mut dyn WalletSessionTransaction,
    random: &mut impl SecureRandom,
    binding: &pb::WalletOpenSessionBinding,
    current: &pb::WalletManagedSessionRecord,
    action: &Action,
    now: UnixTimestamp,
) -> WalletSessionResult<pb::WalletManagedSessionRecord> {
    let previous = read_snapshot(current)?;
    let current_state = state(previous)?;
    if current_state == State::Closed {
        return Err(failure(Reason::Closed));
    }
    let requested = match action {
        Action::Close(close) => close.expected_revision.as_option(),
        Action::Lock(lock) => lock.expected_revision.as_option(),
        Action::Unlock(unlock) => unlock.expected_revision.as_option(),
    }
    .ok_or(failure(Reason::InvalidRequest))?;
    check_revision(previous, requested.value)?;
    let next = requested
        .value
        .checked_add(1)
        .ok_or(failure(Reason::Unavailable))?;
    let next = match (current_state, action) {
        (State::Active | State::Locked, Action::Close(_)) => snapshot(State::Closed, next, now),
        (State::Active, Action::Lock(_)) => {
            let challenge =
                generate_bytes::<WALLET_OPEN_BINDING_BYTES>(random, RngOutputKind::Generic)
                    .map_err(|_| failure(Reason::Unavailable))?;
            if *challenge.as_bytes() == [0; WALLET_OPEN_BINDING_BYTES] {
                return Err(failure(Reason::Unavailable));
            }
            snapshot(State::Locked, next, now).with_unlock_challenge(challenge.as_bytes().to_vec())
        }
        (State::Locked, Action::Unlock(unlock)) => {
            let holder =
                transaction.authenticate_unlock_holder(current, &unlock.holder_authorization)?;
            let after_verification = observe_live(transaction, binding)?;
            if after_verification < now {
                return Err(failure(Reason::Unavailable));
            }
            check_unlock_holder(binding, previous, &holder, after_verification)?;
            snapshot(State::Active, next, after_verification)
        }
        _ => return Err(failure(Reason::InvalidTransition)),
    };
    Ok(pb::WalletManagedSessionRecord::default()
        .with_binding(binding.clone())
        .with_snapshot(next))
}

fn check_unlock_holder(
    binding: &pb::WalletOpenSessionBinding,
    locked: &pb::WalletSessionSnapshot,
    holder: &VerifiedWalletUnlockHolder,
    now: UnixTimestamp,
) -> WalletSessionResult<()> {
    if holder.holder.as_str() != binding.holder_key_handle_id.as_str()
        || holder.authenticated_at < timestamp(locked.changed_at.as_option())?
    {
        return Err(failure(Reason::Denied));
    }
    check_deadline(holder.authenticated_at, holder.expires_at, now)
}

fn check_open_time(
    binding: &pb::WalletOpenSessionBinding,
    now: UnixTimestamp,
) -> WalletSessionResult<()> {
    check_deadline(
        timestamp(binding.authenticated_at.as_option())?,
        timestamp(binding.expires_at.as_option())?,
        now,
    )
}

fn check_deadline(
    authenticated_at: UnixTimestamp,
    expires_at: UnixTimestamp,
    now: UnixTimestamp,
) -> WalletSessionResult<()> {
    let duration = expires_at
        .as_seconds()
        .checked_sub(authenticated_at.as_seconds());
    if now < authenticated_at
        || !duration.is_some_and(|duration| (1..=MAX_OPEN_LIFETIME_SECONDS).contains(&duration))
    {
        return Err(failure(Reason::Denied));
    }
    if now >= expires_at {
        return Err(failure(Reason::Expired));
    }
    Ok(())
}

fn check_revision(snapshot: &pb::WalletSessionSnapshot, expected: u64) -> WalletSessionResult<()> {
    if snapshot.revision.as_option().map(|revision| revision.value) != Some(expected) {
        return Err(failure(Reason::StaleRevision));
    }
    Ok(())
}

fn state(snapshot: &pb::WalletSessionSnapshot) -> WalletSessionResult<State> {
    snapshot
        .state
        .as_known()
        .ok_or(failure(Reason::Unavailable))
}

fn read_snapshot(
    record: &pb::WalletManagedSessionRecord,
) -> WalletSessionResult<&pb::WalletSessionSnapshot> {
    record
        .snapshot
        .as_option()
        .ok_or(failure(Reason::Unavailable))
}

fn timestamp(value: Option<&pb::UnixTimestamp>) -> WalletSessionResult<UnixTimestamp> {
    unix_timestamp_from_proto(value.ok_or(failure(Reason::Unavailable))?)
        .map_err(|_| failure(Reason::Unavailable))
}

fn snapshot(state: State, revision: u64, changed_at: UnixTimestamp) -> pb::WalletSessionSnapshot {
    pb::WalletSessionSnapshot::default()
        .with_state(state)
        .with_revision(revision_to_proto(RecordRevision::new(revision)))
        .with_changed_at(unix_timestamp_to_proto(changed_at))
}

const fn failure(reason: Reason) -> WalletSessionError {
    WalletSessionError { reason }
}

#[cfg(test)]
#[path = "wallet_session_provider_tests.rs"]
mod tests;
