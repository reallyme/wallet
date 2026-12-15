// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use core::cell::Cell;

use buffa::Message;
use reallyme_wallet_proto_codec::wallet_session::{
    decode_wallet_session_transition_response, encode_wallet_session_transition_request,
};

use super::{
    execute_wallet_session_transition_v1, failure, inspect_wallet_session, pb,
    with_active_wallet_session, with_active_wallet_session_in_transaction, Action, Outcome, Reason,
    RecordRevision, State, WalletLifecycleState, WalletSessionResult, WalletSessionStore,
};

#[path = "wallet_session_fixture_test.rs"]
mod fixture;

#[cfg(feature = "native")]
#[path = "wallet_android_key_attestation_provider_tests.rs"]
mod android_key_attestation;

#[cfg(not(feature = "native"))]
#[test]
fn missing_android_spki_parser_fails_closed_before_verification() {
    use core::future::{ready, Future};
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};

    let mut invoked = false;
    let outcome = {
        let verification =
            crate::wallet_android_key_attestation::verify_wallet_android_key_attestation(
                pb::WalletAndroidKeyAttestationScopeV1::default(),
                &[0; 91],
                &[0; 91],
                |_, _| {
                    invoked = true;
                    ready(Err(pb::WalletAndroidKeyAttestationErrorReason::Denied))
                },
            );
        pin!(verification).poll(&mut Context::from_waker(Waker::noop()))
    };
    assert!(matches!(
        outcome,
        Poll::Ready(Err(pb::WalletAndroidKeyAttestationErrorReason::Unavailable))
    ));
    assert!(!invoked);
}

use fixture::{revision, Random, Store, HOLDER, OPEN_EXPIRY, START, UNLOCK_PROOF};

fn close(expected_revision: u64) -> Action {
    pb::CloseWalletSessionRequest::default()
        .with_expected_revision(revision(expected_revision))
        .into()
}

fn lock(expected_revision: u64) -> Action {
    pb::LockWalletSessionRequest::default()
        .with_expected_revision(revision(expected_revision))
        .into()
}

fn unlock(expected_revision: u64, proof: &[u8]) -> Action {
    pb::UnlockWalletSessionRequest::default()
        .with_expected_revision(revision(expected_revision))
        .with_holder_authorization(proof.to_vec())
        .into()
}

fn apply(
    store: &mut Store,
    random: &mut Random,
    binding: &pb::WalletOpenSessionBinding,
    action: Action,
) -> WalletSessionResult<pb::WalletSessionSnapshot> {
    let request = pb::WalletSessionTransitionRequest::default().with_action(action);
    let wire = encode_wallet_session_transition_request(&request).expect("bounded request");
    let response = execute_wallet_session_transition_v1(store, random, binding, &wire)
        .expect("bounded provider outcome");
    let response = decode_wallet_session_transition_response(&response).expect("canonical outcome");
    match response.outcome.as_ref().expect("explicit outcome") {
        Outcome::Session(snapshot) => Ok(snapshot.as_ref().clone()),
        Outcome::Error(reason) => Err(failure(reason.as_known().expect("typed failure"))),
    }
}

fn assert_snapshot(snapshot: &pb::WalletSessionSnapshot, state: State, revision: u64) {
    assert_eq!(snapshot.state.as_known(), Some(state));
    assert_eq!(
        snapshot.revision.as_option().map(|value| value.value),
        Some(revision)
    );
    if state == State::Locked {
        assert_eq!(snapshot.unlock_challenge.len(), 32);
        assert!(snapshot.unlock_challenge.iter().any(|byte| *byte != 0));
    } else {
        assert!(snapshot.unlock_challenge.is_empty());
    }
}

#[test]
fn close_is_terminal_for_only_the_exact_redeemed_attempt() {
    let mut random = Random(17);
    let mut store = Store::new();
    let first = store.open(1, &mut random);
    let second = store.open(2, &mut random);
    assert_snapshot(
        &inspect_wallet_session(&mut store, &first).expect("opened metadata"),
        State::Active,
        1,
    );
    assert_snapshot(
        &apply(&mut store, &mut random, &first, lock(1)).expect("lock"),
        State::Locked,
        2,
    );
    assert_eq!(
        with_active_wallet_session(&mut store, &second, RecordRevision::new(1), || Ok(5)),
        Ok(5)
    );
    assert_snapshot(
        &apply(&mut store, &mut random, &first, close(2)).expect("close a locked session"),
        State::Closed,
        3,
    );
    assert_snapshot(
        &inspect_wallet_session(&mut store, &first).expect("terminal control metadata"),
        State::Closed,
        3,
    );
    for action in [unlock(3, UNLOCK_PROOF), lock(3), close(3)] {
        assert_eq!(
            apply(&mut store, &mut random, &first, action).err(),
            Some(failure(Reason::Closed))
        );
    }
    assert_eq!(
        with_active_wallet_session(&mut store, &first, RecordRevision::new(3), || Ok(1)),
        Err(failure(Reason::Closed))
    );
    assert_snapshot(
        &inspect_wallet_session(&mut store, &second).expect("separate attempt"),
        State::Active,
        1,
    );
    assert_eq!(store.lifecycle, WalletLifecycleState::Active);
    assert_eq!(store.writes, 2);
    assert_eq!(store.unlock_checks, 0);
}

#[test]
fn lock_and_unlock_cannot_revive_an_in_flight_result_or_effect() {
    let mut random = Random(17);
    let mut store = Store::new();
    let binding = store.open(1, &mut random);
    let admitted = RecordRevision::new(1);
    let released = Cell::new(0);
    let release = || {
        released.set(released.get() + 1);
        Ok(())
    };
    with_active_wallet_session(&mut store, &binding, admitted, release).expect("original release");
    store.now += 1;
    let locked = apply(&mut store, &mut random, &binding, lock(1)).expect("lock");
    assert_snapshot(&locked, State::Locked, 2);
    assert_eq!(
        with_active_wallet_session(&mut store, &binding, admitted, release),
        Err(failure(Reason::Locked))
    );
    assert_eq!(
        apply(&mut store, &mut random, &binding, close(1)).err(),
        Some(failure(Reason::StaleRevision))
    );
    store.now += 1;
    store.approve_unlock(&binding);
    assert_snapshot(
        &apply(&mut store, &mut random, &binding, unlock(2, UNLOCK_PROOF)).expect("fresh unlock"),
        State::Active,
        3,
    );
    assert_eq!(
        with_active_wallet_session(&mut store, &binding, admitted, release),
        Err(failure(Reason::StaleRevision))
    );
    assert_eq!(released.get(), 1);
    with_active_wallet_session(&mut store, &binding, RecordRevision::new(3), release)
        .expect("fresh revision may release");
    assert_eq!(released.get(), 2);
    store
        .transact_wallet_session(&binding, |transaction| {
            with_active_wallet_session_in_transaction(
                transaction,
                &binding,
                RecordRevision::new(3),
                |shared| {
                    assert!(shared.read_redeemed_session(&binding)?.is_some());
                    release()
                },
            )
        })
        .expect("release from the caller's existing protected transaction");
    assert_eq!(released.get(), 3);
    let locked_again = apply(&mut store, &mut random, &binding, lock(3)).expect("renewed lock");
    assert_ne!(locked.unlock_challenge, locked_again.unlock_challenge);
    assert_eq!(
        apply(&mut store, &mut random, &binding, unlock(4, UNLOCK_PROOF)).err(),
        Some(failure(Reason::Denied))
    );
    assert_snapshot(
        &inspect_wallet_session(&mut store, &binding).expect("still locked"),
        State::Locked,
        4,
    );
}

#[test]
fn unlock_requires_current_holder_exact_challenge_and_fresh_time() {
    let mut random = Random(17);
    let mut store = Store::new();
    let binding = store.open(1, &mut random);
    assert_eq!(
        apply(&mut store, &mut random, &binding, unlock(1, UNLOCK_PROOF)).err(),
        Some(failure(Reason::InvalidTransition))
    );
    store.now = START + 5;
    apply(&mut store, &mut random, &binding, lock(1)).expect("lock");
    store.now = START + 8;
    store.approve_unlock(&binding);
    assert_eq!(
        apply(
            &mut store,
            &mut random,
            &binding,
            unlock(2, b"unrelated open proof")
        )
        .err(),
        Some(failure(Reason::Denied))
    );
    let approval = store.approved.as_mut().expect("exact challenge approval");
    approval.holder = "substituted-holder";
    assert_eq!(
        apply(&mut store, &mut random, &binding, unlock(2, UNLOCK_PROOF)).err(),
        Some(failure(Reason::Denied))
    );
    let approval = store.approved.as_mut().expect("valid holder approval");
    approval.holder = HOLDER;
    approval.verified_at = START + 4;
    assert_eq!(
        apply(&mut store, &mut random, &binding, unlock(2, UNLOCK_PROOF)).err(),
        Some(failure(Reason::Denied))
    );
    let approval = store.approved.as_mut().expect("approval due to expire");
    approval.verified_at = START + 5;
    approval.expires_at = START + 8;
    assert_eq!(
        apply(&mut store, &mut random, &binding, unlock(2, UNLOCK_PROOF)).err(),
        Some(failure(Reason::Expired))
    );
    store.approve_unlock(&binding);
    store.deny_after_unlock_authentication = true;
    assert_eq!(
        apply(&mut store, &mut random, &binding, unlock(2, UNLOCK_PROOF)).err(),
        Some(failure(Reason::Denied))
    );
    store.deny_after_unlock_authentication = false;
    store.current_holder = HOLDER;
    let locked = inspect_wallet_session(&mut store, &binding).expect("locked at original revision");
    assert_snapshot(&locked, State::Locked, 2);
    store.now = OPEN_EXPIRY - 1;
    store.approve_unlock(&binding);
    let unlocked = apply(&mut store, &mut random, &binding, unlock(2, UNLOCK_PROOF))
        .expect("unlock inside open deadline");
    assert_snapshot(&unlocked, State::Active, 3);
    store.now = OPEN_EXPIRY;
    assert_eq!(
        with_active_wallet_session(&mut store, &binding, RecordRevision::new(3), || Ok(())),
        Err(failure(Reason::Expired))
    );
}

#[test]
fn rejects_unredeemed_foreign_and_stale_installations() {
    let mut random = Random(17);
    let mut store = Store::new();
    let pending = store.reserve(1, &mut random);
    let unredeemed = pending.binding.as_option().expect("acquired binding");
    assert_eq!(
        apply(&mut store, &mut random, unredeemed, lock(1)).err(),
        Some(failure(Reason::Denied))
    );
    let binding = store.redeem(&pending).expect("commit redemption");
    let foreign_instance = binding.clone().with_wallet_instance_id("other-instance");
    let foreign_holder = binding.clone().with_holder_key_handle_id("other-holder");
    let foreign_attempt = binding.clone().with_attempt_id(vec![6; 32]);
    store.bypass_lookup = true;
    for foreign in [foreign_instance, foreign_holder, foreign_attempt] {
        assert_eq!(
            apply(&mut store, &mut random, &foreign, close(1)).err(),
            Some(failure(Reason::Denied))
        );
    }
    store.bypass_lookup = false;
    store.lifecycle_revision += 1;
    assert_eq!(
        inspect_wallet_session(&mut store, &binding).err(),
        Some(failure(Reason::Denied))
    );
    store.lifecycle_revision -= 1;
    store.lifecycle = WalletLifecycleState::Suspended;
    assert_eq!(
        inspect_wallet_session(&mut store, &binding).err(),
        Some(failure(Reason::Denied))
    );
    store.lifecycle = WalletLifecycleState::Active;
    store.installation = [8; 32];
    assert_eq!(
        inspect_wallet_session(&mut store, &binding).err(),
        Some(failure(Reason::Denied))
    );
    assert_eq!(store.writes, 0);
}

#[test]
fn malformed_control_and_commit_fence_fail_without_updating_the_session() {
    let mut random = Random(17);
    let mut store = Store::new();
    let binding = store.open(1, &mut random);
    let unset = pb::WalletSessionTransitionRequest::default();
    let oversized =
        pb::WalletSessionTransitionRequest::default().with_action(unlock(1, &vec![1; 4_097]));
    let zero_rev = pb::WalletSessionTransitionRequest::default().with_action(lock(0));
    for invalid in [unset, oversized, zero_rev] {
        assert!(encode_wallet_session_transition_request(&invalid).is_err());
        let wire = invalid.encode_to_vec();
        let result = execute_wallet_session_transition_v1(&mut store, &mut random, &binding, &wire)
            .expect("error frame");
        assert_eq!(
            decode_wallet_session_transition_response(&result)
                .expect("typed error response")
                .outcome,
            Some(Outcome::Error(Reason::InvalidRequest.into()))
        );
    }
    assert_eq!(store.reads, 0);
    assert_eq!(store.writes, 0);

    store.deny_release = true;
    assert_eq!(
        apply(&mut store, &mut random, &binding, close(1)).err(),
        Some(failure(Reason::Denied))
    );
    store.deny_release = false;
    assert_snapshot(
        &inspect_wallet_session(&mut store, &binding).expect("failed first write rolled back"),
        State::Active,
        1,
    );
    let mut zero_random = Random(0);
    assert_eq!(
        apply(&mut store, &mut zero_random, &binding, lock(1)).err(),
        Some(failure(Reason::Unavailable))
    );
    let at_limit = inspect_wallet_session(&mut store, &binding)
        .expect("current session")
        .with_revision(revision(u64::MAX));
    store.records[0] = store.records[0].clone().with_snapshot(at_limit);
    assert_eq!(
        apply(&mut store, &mut random, &binding, close(u64::MAX)).err(),
        Some(failure(Reason::Unavailable))
    );
    assert_eq!(store.writes, 0);
}

#[cfg(unix)]
#[test]
fn closed_session_survives_durable_commit_with_lost_delivery() {
    use reallyme_wallet_proto_codec::wallet_session::decode_wallet_managed_session_record;
    use zeroize::Zeroizing;

    let directory = tempfile::tempdir().expect("private session journal fixture");
    let path = directory.path().join("session.pb");
    let mut random = Random(17);
    let (binding, redemption) = {
        let mut store = Store::new();
        store.disk = Some(path.clone());
        let redemption = store.reserve(1, &mut random);
        let binding = store.redeem(&redemption).expect("durable session start");
        store.lose_delivery = true;
        assert_eq!(
            apply(&mut store, &mut random, &binding, close(1)).err(),
            Some(failure(Reason::Unavailable))
        );
        (binding, redemption)
    };
    let bytes = Zeroizing::new(std::fs::read(path).expect("read original committed session"));
    let mut reopened = Store::new();
    reopened
        .records
        .push(decode_wallet_managed_session_record(&bytes).expect("authenticated fixture row"));
    assert_snapshot(
        &inspect_wallet_session(&mut reopened, &binding).expect("recovered terminal revision"),
        State::Closed,
        2,
    );
    assert_eq!(
        reopened.redeem(&redemption).err().map(|error| error.reason),
        Some(crate::WalletOpenSessionErrorReason::Replay)
    );
    assert_eq!(
        apply(
            &mut reopened,
            &mut random,
            &binding,
            unlock(2, UNLOCK_PROOF)
        )
        .err(),
        Some(failure(Reason::Closed))
    );
    assert_eq!(reopened.writes, 0);
}
