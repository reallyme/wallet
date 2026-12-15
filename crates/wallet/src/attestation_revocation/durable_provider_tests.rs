// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![cfg(unix)]
#![allow(clippy::expect_used)]

use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

use super::{
    failure, pb, NativeWalletAttestationRevocationProvider, Reason,
    WalletAttestationRevocationAction, WalletAttestationRevocationAuthority,
    WalletAttestationRevocationPermit, WalletAttestationRevocationProvider,
    WalletAttestationRevocationReceiptVerifier, WalletAttestationRevocationResult,
};
use reallyme_wallet_types::UnixTimestamp;

#[path = "durable_provider_fixture_test.rs"]
mod fixture;

use fixture::{Directory, Store};
use pb::wallet_attestation_revocation_response::Outcome;

const PROVIDER: [u8; 32] = [1; 32];
const ACTOR: [u8; 32] = [4; 32];
const NOW: i64 = 1_800_000_100;

fn target() -> pb::WalletAttestationRevocationTarget {
    pb::WalletAttestationRevocationTarget::default()
        .with_provider_trust_source_id(PROVIDER.to_vec())
        .with_attestation_signer_spki_sha256(vec![2; 32])
        .with_wallet_unit_id("test-wallet-unit")
        .with_attestation_sha256(vec![3; 32])
        .with_status_list_uri("https://wallet-provider.example/attestation-status")
        .with_status_list_index(0)
        .with_assignment_revision(1)
}

fn intent() -> pb::WalletAttestationRevocationIntent {
    pb::WalletAttestationRevocationIntent::default()
        .with_target(target())
        .with_actor_scope_sha256(ACTOR.to_vec())
        .with_idempotency_key(vec![5; 32])
}

fn commit(
    intent: pb::WalletAttestationRevocationIntent,
) -> pb::CommitWalletAttestationRevocationRequest {
    pb::CommitWalletAttestationRevocationRequest::default()
        .with_intent(intent)
        .with_actor_authorization(vec![b'w'])
}

fn recover(
    intent: pb::WalletAttestationRevocationIntent,
) -> pb::GetWalletAttestationRevocationRequest {
    pb::GetWalletAttestationRevocationRequest::default()
        .with_intent(intent)
        .with_actor_authorization(vec![b'r'])
}

fn receipt() -> pb::WalletAttestationRevocationReceipt {
    pb::WalletAttestationRevocationReceipt::default()
        .with_publication(
            pb::WalletAttestationRevocationPublication::default()
                .with_intent(intent())
                .with_status_list_sha256(vec![6; 32])
                .with_publication_revision(7)
                .with_published_at_unix(NOW + 1),
        )
        .with_provider_authentication(vec![b'v'])
}

struct Authority {
    now: AtomicI64,
    checks: AtomicUsize,
    reject_check: usize,
}

impl Authority {
    fn new(reject_check: usize) -> Self {
        Self {
            now: AtomicI64::new(NOW),
            checks: AtomicUsize::new(0),
            reject_check,
        }
    }
}

struct Permit<'a>(&'a Authority);

impl WalletAttestationRevocationPermit for Permit<'_> {
    fn actor_scope_sha256(&self) -> &[u8; 32] {
        &ACTOR
    }

    fn authorized_now(&self) -> WalletAttestationRevocationResult<UnixTimestamp> {
        if self.0.checks.fetch_add(1, Ordering::SeqCst) == self.0.reject_check {
            return Err(failure(Reason::Denied));
        }
        UnixTimestamp::from_seconds(self.0.now.load(Ordering::SeqCst))
            .map_err(|_| failure(Reason::Unavailable))
    }
}

impl WalletAttestationRevocationAuthority for Authority {
    fn authorize(
        &self,
        action: WalletAttestationRevocationAction,
        _: &pb::WalletAttestationRevocationIntent,
        proof: &[u8],
    ) -> WalletAttestationRevocationResult<Box<dyn WalletAttestationRevocationPermit + '_>> {
        match (action, proof) {
            (WalletAttestationRevocationAction::Revoke, b"w")
            | (WalletAttestationRevocationAction::Recover, b"r") => Ok(Box::new(Permit(self))),
            _ => Err(failure(Reason::Denied)),
        }
    }
}

#[derive(Default)]
struct Verifier(AtomicUsize);

impl WalletAttestationRevocationReceiptVerifier for Verifier {
    fn verify_wallet_attestation_revocation_receipt(
        &self,
        expected: &pb::WalletAttestationRevocationIntent,
        receipt: &pb::WalletAttestationRevocationReceipt,
    ) -> WalletAttestationRevocationResult<()> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let publication = receipt
            .publication
            .as_option()
            .ok_or(failure(Reason::PublicationUnverified))?;
        if publication.intent.as_option() != Some(expected)
            || publication.status_list_sha256.as_slice() != [6; 32]
            || receipt.provider_authentication.as_slice() != b"v"
        {
            return Err(failure(Reason::PublicationUnverified));
        }
        Ok(())
    }
}

fn reject<T>(result: WalletAttestationRevocationResult<T>, reason: Reason) {
    assert_eq!(result.err(), Some(failure(reason)));
}

#[test]
fn lost_commit_recovers_the_original_attempt_and_receipt_across_reopen(
) -> WalletAttestationRevocationResult<()> {
    let directory = Directory::create();
    let authority = Authority::new(usize::MAX);
    let verifier = Verifier::default();
    {
        let store = Store::open(directory.path());
        store.lose_commit_response.store(true, Ordering::SeqCst);
        let provider = NativeWalletAttestationRevocationProvider::new(
            PROVIDER, &authority, &store, &verifier,
        )?;
        reject(
            provider.commit_verified_request(&commit(intent()), NOW),
            Reason::Unavailable,
        );
        assert_eq!(store.writes.load(Ordering::SeqCst), 1);
    }
    {
        let store = Store::open(directory.path());
        let provider = NativeWalletAttestationRevocationProvider::new(
            PROVIDER, &authority, &store, &verifier,
        )?;
        authority.now.store(NOW + 3_600, Ordering::SeqCst);
        let pending = provider.get_wallet_attestation_revocation(&recover(intent()))?;
        assert!(matches!(pending.outcome, Some(Outcome::Pending(_))));
        assert_eq!(store.writes.load(Ordering::SeqCst), 0);
        reject(
            provider.commit_verified_request(
                &commit(intent().with_target(target().with_wallet_unit_id("another-unit"))),
                NOW,
            ),
            Reason::IdempotencyConflict,
        );
        let original = receipt();
        store.lose_commit_response.store(true, Ordering::SeqCst);
        reject(
            provider.record_publication_receipt(&original),
            Reason::Unavailable,
        );
        assert_eq!(store.writes.load(Ordering::SeqCst), 1);
    }
    let store = Store::open(directory.path());
    let provider =
        NativeWalletAttestationRevocationProvider::new(PROVIDER, &authority, &store, &verifier)?;
    let original = receipt();
    let recovered = provider.get_wallet_attestation_revocation(&recover(intent()))?;
    assert_eq!(recovered.outcome, Some(Outcome::from(original.clone())));
    provider.record_publication_receipt(&original)?;
    assert_eq!(verifier.0.load(Ordering::SeqCst), 1);
    assert_eq!(store.writes.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn unauthorized_or_stale_commits_leave_no_attempt() -> WalletAttestationRevocationResult<()> {
    let directory = Directory::create();
    let store = Store::open(directory.path());
    let verifier = Verifier::default();
    let authority = Authority::new(1);
    let provider =
        NativeWalletAttestationRevocationProvider::new(PROVIDER, &authority, &store, &verifier)?;
    reject(
        provider
            .commit_verified_request(&commit(intent()).with_actor_authorization(vec![b'r']), NOW),
        Reason::Denied,
    );
    reject(
        provider
            .commit_verified_request(&commit(intent().with_actor_scope_sha256(vec![9; 32])), NOW),
        Reason::Denied,
    );
    // The host approves the first check and withdraws approval at commit.
    reject(
        provider.commit_verified_request(&commit(intent()), NOW),
        Reason::Denied,
    );
    authority.now.store(NOW + 1, Ordering::SeqCst);
    reject(
        provider.commit_verified_request(&commit(intent()), NOW),
        Reason::Denied,
    );
    reject(
        provider.get_wallet_attestation_revocation(&recover(intent())),
        Reason::AttemptNotFound,
    );
    assert_eq!(store.writes.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn two_attempts_can_revoke_the_exact_assignment_only_once() -> WalletAttestationRevocationResult<()>
{
    let directory = Directory::create();
    let store = Store::open(directory.path());
    let authority = Authority::new(usize::MAX);
    let verifier = Verifier::default();
    let provider =
        NativeWalletAttestationRevocationProvider::new(PROVIDER, &authority, &store, &verifier)?;
    for substituted in [
        target().with_provider_trust_source_id(vec![8; 32]),
        target().with_wallet_unit_id("another-unit"),
        target().with_attestation_signer_spki_sha256(vec![8; 32]),
        target().with_attestation_sha256(vec![8; 32]),
        target().with_status_list_uri("https://wallet-provider.example/other-list"),
        target().with_status_list_index(1),
        target().with_assignment_revision(2),
    ] {
        reject(
            provider.commit_verified_request(&commit(intent().with_target(substituted)), NOW),
            Reason::AssignmentMismatch,
        );
    }
    let first = commit(intent());
    let second = commit(intent().with_idempotency_key(vec![8; 32]));
    std::thread::scope(|scope| {
        let first = scope.spawn(|| provider.commit_verified_request(&first, NOW));
        let second = scope.spawn(|| provider.commit_verified_request(&second, NOW));
        let outcomes = [
            first.join().expect("first provider call"),
            second.join().expect("second provider call"),
        ];
        assert_eq!(outcomes.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            outcomes
                .iter()
                .filter_map(|result| result.as_ref().err())
                .next(),
            Some(&failure(Reason::AssignmentMismatch))
        );
    });
    assert_eq!(store.writes.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn only_the_committed_attempt_accepts_one_verified_publication(
) -> WalletAttestationRevocationResult<()> {
    let directory = Directory::create();
    let store = Store::open(directory.path());
    let authority = Authority::new(usize::MAX);
    let verifier = Verifier::default();
    let provider =
        NativeWalletAttestationRevocationProvider::new(PROVIDER, &authority, &store, &verifier)?;
    let original = receipt();
    reject(
        provider.record_publication_receipt(&original),
        Reason::AttemptNotFound,
    );
    assert_eq!(verifier.0.load(Ordering::SeqCst), 0);

    provider.commit_verified_request(&commit(intent()), NOW)?;
    let publication = original
        .publication
        .as_option()
        .expect("fixture publication");
    reject(
        provider.record_publication_receipt(
            &original
                .clone()
                .with_publication(publication.clone().with_published_at_unix(NOW - 1)),
        ),
        Reason::PublicationUnverified,
    );
    reject(
        provider.record_publication_receipt(
            &original.clone().with_publication(
                publication
                    .clone()
                    .with_intent(intent().with_target(target().with_status_list_index(1))),
            ),
        ),
        Reason::IdempotencyConflict,
    );
    reject(
        provider
            .record_publication_receipt(&original.clone().with_provider_authentication(vec![b'x'])),
        Reason::PublicationUnverified,
    );
    reject(
        provider.record_publication_receipt(
            &original
                .clone()
                .with_publication(publication.clone().with_status_list_sha256(vec![8; 32])),
        ),
        Reason::PublicationUnverified,
    );
    assert_eq!(store.writes.load(Ordering::SeqCst), 1);
    assert!(matches!(
        provider
            .get_wallet_attestation_revocation(&recover(intent()))?
            .outcome,
        Some(Outcome::Pending(_))
    ));

    provider.record_publication_receipt(&original)?;
    reject(
        provider.record_publication_receipt(
            &original
                .clone()
                .with_publication(publication.clone().with_publication_revision(8)),
        ),
        Reason::IdempotencyConflict,
    );
    assert_eq!(
        provider
            .get_wallet_attestation_revocation(&recover(intent()))?
            .outcome,
        Some(Outcome::from(original))
    );
    assert_eq!(store.writes.load(Ordering::SeqCst), 2);
    assert_eq!(verifier.0.load(Ordering::SeqCst), 3);
    Ok(())
}

#[test]
fn concurrently_verified_publications_cannot_replace_the_first_receipt(
) -> WalletAttestationRevocationResult<()> {
    struct ConcurrentVerifier {
        verified: Verifier,
        arrived: Mutex<u8>,
        ready: Condvar,
    }

    impl WalletAttestationRevocationReceiptVerifier for ConcurrentVerifier {
        fn verify_wallet_attestation_revocation_receipt(
            &self,
            expected: &pb::WalletAttestationRevocationIntent,
            receipt: &pb::WalletAttestationRevocationReceipt,
        ) -> WalletAttestationRevocationResult<()> {
            let result = self
                .verified
                .verify_wallet_attestation_revocation_receipt(expected, receipt);
            // Hold both verifications before they can race for the writer.
            // Bound the wait so an early provider refusal fails the test.
            let mut arrived = self.arrived.lock().expect("verification rendezvous");
            *arrived = arrived.checked_add(1).expect("fixture verifier count");
            self.ready.notify_all();
            let (_arrived, result_wait) = self
                .ready
                .wait_timeout_while(arrived, Duration::from_secs(5), |count| *count < 2)
                .expect("wait for the other fixture verifier");
            assert!(!result_wait.timed_out());
            result
        }
    }

    let directory = Directory::create();
    let store = Store::open(directory.path());
    let authority = Authority::new(usize::MAX);
    let verifier = ConcurrentVerifier {
        verified: Verifier::default(),
        arrived: Mutex::new(0),
        ready: Condvar::new(),
    };
    let provider =
        NativeWalletAttestationRevocationProvider::new(PROVIDER, &authority, &store, &verifier)?;
    provider.commit_verified_request(&commit(intent()), NOW)?;
    let first = receipt();
    let publication = first.publication.as_option().expect("fixture publication");
    let second = first
        .clone()
        .with_publication(publication.clone().with_publication_revision(8));

    let (first_result, second_result) = std::thread::scope(|scope| {
        let first_call = scope.spawn(|| provider.record_publication_receipt(&first));
        let second_call = scope.spawn(|| provider.record_publication_receipt(&second));
        (
            first_call.join().expect("first publication call"),
            second_call.join().expect("second publication call"),
        )
    });
    let original = if first_result.is_ok() {
        reject(second_result, Reason::IdempotencyConflict);
        first
    } else {
        reject(first_result, Reason::IdempotencyConflict);
        assert!(second_result.is_ok());
        second
    };
    let recovered = provider.get_wallet_attestation_revocation(&recover(intent()))?;
    assert_eq!(recovered.outcome, Some(Outcome::from(original)));
    assert_eq!(store.writes.load(Ordering::SeqCst), 2);
    Ok(())
}
