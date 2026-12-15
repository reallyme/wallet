// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cell::Cell;
use std::rc::Rc;

use openid4vci_profiles::ReuseMethodSet;
use openid4vci_types::{
    CredentialEnvelope, CredentialOffer, CredentialPayload, CredentialResponse,
    DeferredCredentialRequest,
};
use reallyme_openid4vci_wallet::CredentialOfferGrantType;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_storage::{StorageError, StorageErrorReason as StoreReason, StorageResult};
use reallyme_wallet_types::{RecordRevision, UnixTimestamp, Versioned, MAX_FLOW_EFFECT_BYTES};
use secrecy::SecretBox;
use serde_json::json;
use zeroize::Zeroizing;

use super::{deferred_session, timestamp, token_handle, AcceptProofVerifier, TestError};
use crate::deferred_issuance::{
    DeferredIssuanceError, DeferredIssuanceErrorReason as Reason, DeferredIssuanceId,
    DeferredIssuanceJournal, DeferredIssuanceSnapshotCodec, DeferredPollAttempt,
    DeferredPollProgress, DeferredPollReceipt, DeferredPollReconciler,
    DurableDeferredCredentialTransport, DurableDeferredIssuance, RestoredDeferredIssuance,
};
use crate::issue::deferred_status;
use crate::test_support::issuer_metadata;
use crate::{
    restore_openid4vci_issuance_session, DeferredPollSchedule, FlowError, FlowErrorReason,
    FlowResult, IssuanceCheckpointKey, IssuanceResumeProof, IssuanceState,
    OpenId4VciAccessTokenHandle, OpenId4VciIssuanceSession,
};

const BINDING: [u8; 32] = [0x41; 32];
const KEY: [u8; 32] = [0x29; 32];

fn invalid_flow() -> FlowError {
    FlowError::new(FlowErrorReason::InvalidOpenId4VciState)
}

fn key() -> FlowResult<IssuanceCheckpointKey> {
    IssuanceCheckpointKey::new(SecretBox::new(Box::new(KEY)))
}

struct FixtureCodec(OpenId4VciIssuanceSession);

impl DeferredIssuanceSnapshotCodec for FixtureCodec {
    fn encode(&mut self, session: &OpenId4VciIssuanceSession) -> FlowResult<Zeroizing<Vec<u8>>> {
        let response = session.credential_response().ok_or_else(invalid_flow)?;
        let json = response.to_json().map_err(|_| invalid_flow())?;
        Ok(Zeroizing::new(json.into_bytes()))
    }

    fn restore(
        &mut self,
        snapshot: &[u8],
        proof: IssuanceResumeProof<'_>,
    ) -> FlowResult<OpenId4VciIssuanceSession> {
        // Unchanged fixture inputs come from the host. Reconstruct each stage
        // through the public Wallet restore function and its actual proof.
        let json = core::str::from_utf8(snapshot).map_err(|_| invalid_flow())?;
        let response = CredentialResponse::parse_json(json).map_err(|_| invalid_flow())?;
        let deferred = deferred_status(&response)?;
        let state = if deferred.is_some() {
            IssuanceState::Deferred
        } else {
            IssuanceState::CredentialReceived
        };
        let offer = CredentialOffer::authorization_code(
            "https://issuer.example".to_owned(),
            vec!["pid".to_owned()],
            None,
        )
        .map_err(|_| invalid_flow())?;
        restore_openid4vci_issuance_session(
            state,
            offer,
            &issuer_metadata()?,
            CredentialOfferGrantType::AuthorizationCode,
            "https://issuer.example".to_owned(),
            ReuseMethodSet::new(0).map_err(|_| invalid_flow())?,
            self.0.credential_request().cloned(),
            self.0.credential_binding_key_handle_ids().to_vec(),
            self.0.wallet_unit_attestation().cloned(),
            Some(response),
            deferred,
            self.0.access_token_binding_handle().cloned(),
            &AcceptProofVerifier,
            Some(proof),
        )
    }
}

#[derive(Default)]
struct Journal {
    current: Option<Zeroizing<Vec<u8>>>,
    revision: Rc<Cell<u64>>,
    refuse_write: Option<u64>,
    lose_ack: Option<u64>,
}

impl Journal {
    fn reopened(self) -> Self {
        Self {
            current: self.current,
            revision: Rc::new(Cell::new(self.revision.get())),
            ..Self::default()
        }
    }
}

impl DeferredIssuanceJournal for Journal {
    fn create(&mut self, _: &DeferredIssuanceId, checkpoint: &[u8]) -> StorageResult<()> {
        if self.current.is_some() {
            return Err(StorageError::new(StoreReason::RecordAlreadyExists));
        }
        self.current = Some(Zeroizing::new(checkpoint.to_vec()));
        self.revision.set(1);
        Ok(())
    }

    fn read(
        &mut self,
        _: &DeferredIssuanceId,
    ) -> StorageResult<Option<Versioned<Zeroizing<Vec<u8>>>>> {
        Ok(self
            .current
            .as_ref()
            .map(|value| Versioned::new(value.clone(), RecordRevision::new(self.revision.get()))))
    }

    fn compare_and_swap(
        &mut self,
        _: &DeferredIssuanceId,
        expected: RecordRevision,
        checkpoint: &[u8],
    ) -> StorageResult<RecordRevision> {
        if expected.value() != self.revision.get() || self.refuse_write == Some(expected.value()) {
            return Err(StorageError::new(StoreReason::RevisionConflict));
        }
        let next = expected
            .value()
            .checked_add(1)
            .ok_or(StorageError::new(StoreReason::JournalRejected))?;
        self.current = Some(Zeroizing::new(checkpoint.to_vec()));
        self.revision.set(next);
        if self.lose_ack == Some(next) {
            return Err(StorageError::new(StoreReason::JournalRejected));
        }
        Ok(RecordRevision::new(next))
    }
}

#[derive(Clone, Copy)]
enum Response {
    Unknown,
    Pending,
    OtherTransaction,
    Credential,
}

impl Response {
    fn resolve(self) -> FlowResult<CredentialResponse> {
        match self {
            Self::Unknown => {
                return Err(FlowError::new(
                    FlowErrorReason::OpenId4VciIssuerTransportRejected,
                ))
            }
            Self::Pending => CredentialResponse::deferred("txn-1".to_owned(), 45),
            Self::OtherTransaction => CredentialResponse::deferred("unrelated".to_owned(), 45),
            Self::Credential => CredentialResponse::immediate(
                vec![CredentialEnvelope {
                    credential: CredentialPayload::Json(json!({"vct": "pid"})),
                }],
                None,
            ),
        }
        .map_err(|_| invalid_flow())
    }
}

struct Transport {
    sends: usize,
    prepares: usize,
    response: Response,
    received_at: i64,
    revision: Rc<Cell<u64>>,
    oversized: bool,
    observed: Option<DeferredPollAttempt>,
}

impl Transport {
    fn new(journal: &Journal, response: Response, received_at: i64) -> Self {
        Self {
            sends: 0,
            prepares: 0,
            response,
            received_at,
            revision: Rc::clone(&journal.revision),
            oversized: false,
            observed: None,
        }
    }
}

impl DurableDeferredCredentialTransport for Transport {
    fn prepare(
        &mut self,
        _: &OpenId4VciIssuanceSession,
        request: &DeferredCredentialRequest,
    ) -> FlowResult<Zeroizing<Vec<u8>>> {
        self.prepares += 1;
        if self.oversized {
            return Ok(Zeroizing::new(vec![0; MAX_FLOW_EFFECT_BYTES + 1]));
        }
        assert_eq!(request.transaction_id, "txn-1");
        // Simulate the finalized encrypted wire representation with opaque bytes.
        Ok(Zeroizing::new(vec![0x8f, 0xcb, 0x14]))
    }

    fn send(
        &mut self,
        _: &OpenId4VciIssuanceSession,
        token: &OpenId4VciAccessTokenHandle,
        attempt: &DeferredPollAttempt,
        body: &[u8],
    ) -> FlowResult<DeferredPollReceipt> {
        self.sends += 1;
        assert_eq!(self.revision.get(), u64::from(attempt.number()) * 2);
        assert_eq!(token.id().as_str(), "token-handle-1");
        assert_eq!(body, [0x8f, 0xcb, 0x14]);
        assert_eq!(
            attempt.request_sha256(),
            crypto_sha2_256::digest(body).as_bytes()
        );
        self.observed = Some(copy_attempt(attempt)?);
        Ok(DeferredPollReceipt::new(
            copy_attempt(attempt)?,
            self.response.resolve()?,
            timestamp(self.received_at).map_err(|_| invalid_flow())?,
        ))
    }
}

fn copy_attempt(attempt: &DeferredPollAttempt) -> FlowResult<DeferredPollAttempt> {
    Ok(DeferredPollAttempt::new(
        DeferredIssuanceId::new(*attempt.issuance().as_bytes()).map_err(|_| invalid_flow())?,
        attempt.number(),
        *attempt.request_sha256(),
    ))
}

struct Receipts(Option<DeferredPollReceipt>);

impl DeferredPollReconciler for Receipts {
    fn lookup(
        &mut self,
        _: &OpenId4VciIssuanceSession,
        _: &DeferredPollAttempt,
    ) -> FlowResult<Option<DeferredPollReceipt>> {
        Ok(self.0.take())
    }
}

fn assert_error<T>(result: Result<T, DeferredIssuanceError>, expected: Reason) {
    assert_eq!(result.err().map(|error| error.reason), Some(expected));
}

fn install(journal: &mut Journal) -> Result<(), CaseError> {
    let session = deferred_session()?;
    let mut codec = FixtureCodec(session.clone());
    DurableDeferredIssuance::new(
        &DeferredIssuanceId::new(BINDING)?,
        &key()?,
        journal,
        &mut codec,
    )
    .start(&session, timestamp(100)?)?;
    Ok(())
}

fn assert_waiting(state: &RestoredDeferredIssuance, attempts: u32, last: i64, received_at: i64) {
    assert_eq!(state.progress(), DeferredPollProgress::Waiting);
    assert_eq!(state.attempts(), attempts);
    assert_eq!(state.first_deferred_at().as_seconds(), 100);
    assert_eq!(
        state.last_polled_at().map(|time| time.as_seconds()),
        Some(last)
    );
    assert_eq!(
        state
            .last_pending_received_at()
            .map(UnixTimestamp::as_seconds),
        Some(received_at)
    );
}

#[derive(Debug, thiserror::Error)]
enum CaseError {
    #[error(transparent)]
    Fixture(#[from] TestError),
    #[error(transparent)]
    Flow(#[from] FlowError),
    #[error(transparent)]
    Time(#[from] reallyme_wallet_types::WalletTypesError),
    #[error(transparent)]
    Deferred(#[from] DeferredIssuanceError),
}

#[test]
fn interrupted_dispatch_restores_spent_reservation_and_reconciles_exact_attempt(
) -> Result<(), CaseError> {
    let session = deferred_session()?;
    let token = token_handle(&session)?;
    let binding = DeferredIssuanceId::new(BINDING)?;
    let mut journal = Journal::default();
    install(&mut journal)?;
    let mut transport = Transport::new(&journal, Response::Unknown, 130);
    {
        let mut codec = FixtureCodec(session.clone());
        let key = key()?;
        let mut issuance = DurableDeferredIssuance::new(&binding, &key, &mut journal, &mut codec);
        assert_error(
            issuance.poll(&token, timestamp(130)?, &mut transport),
            Reason::ReconciliationRequired,
        );
    }
    assert_eq!(transport.sends, 1);
    let first = transport.observed.as_ref().ok_or_else(invalid_flow)?;

    let mut journal = journal.reopened();
    let mut transport = Transport::new(&journal, Response::Credential, 236);
    let mut codec = FixtureCodec(deferred_session()?);
    let key = key()?;
    let mut issuance = DurableDeferredIssuance::new(&binding, &key, &mut journal, &mut codec);
    let restored = issuance.restore()?;
    assert_eq!(
        restored.progress(),
        DeferredPollProgress::ReconciliationRequired
    );
    assert_eq!(restored.attempts(), 1);
    assert_eq!(restored.last_polled_at(), Some(timestamp(130)?));
    assert!(restored.last_pending_received_at().is_none());
    assert_error(
        issuance.poll(&token, timestamp(200)?, &mut transport),
        Reason::ReconciliationRequired,
    );
    assert_error(
        issuance.reconcile(&mut Receipts(None)),
        Reason::ReconciliationRequired,
    );
    for attempt in [
        DeferredPollAttempt::new(
            DeferredIssuanceId::new(BINDING)?,
            2,
            *first.request_sha256(),
        ),
        DeferredPollAttempt::new(DeferredIssuanceId::new(BINDING)?, 1, [0xaa; 32]),
        DeferredPollAttempt::new(
            DeferredIssuanceId::new([0xbb; 32])?,
            1,
            *first.request_sha256(),
        ),
    ] {
        let receipt =
            DeferredPollReceipt::new(attempt, Response::Pending.resolve()?, timestamp(190)?);
        assert_error(
            issuance.reconcile(&mut Receipts(Some(receipt))),
            Reason::ReconciliationRequired,
        );
    }
    let wrong_transaction = DeferredPollReceipt::new(
        copy_attempt(first)?,
        Response::OtherTransaction.resolve()?,
        timestamp(190)?,
    );
    assert_error(
        issuance.reconcile(&mut Receipts(Some(wrong_transaction))),
        Reason::ReconciliationRequired,
    );
    let retrograde = DeferredPollReceipt::new(
        copy_attempt(first)?,
        Response::Pending.resolve()?,
        timestamp(129)?,
    );
    assert_error(
        issuance.reconcile(&mut Receipts(Some(retrograde))),
        Reason::ReconciliationRequired,
    );
    assert_eq!(
        issuance.restore()?.progress(),
        DeferredPollProgress::ReconciliationRequired
    );
    assert_eq!((transport.prepares, transport.sends), (0, 0));

    let receipt = DeferredPollReceipt::new(
        copy_attempt(first)?,
        Response::Pending.resolve()?,
        timestamp(190)?,
    );
    let restored = issuance.reconcile(&mut Receipts(Some(receipt)))?;
    assert_waiting(&restored, 1, 130, 190);
    let replay = DeferredPollReceipt::new(
        copy_attempt(first)?,
        Response::Pending.resolve()?,
        timestamp(190)?,
    );
    assert_error(
        issuance.reconcile(&mut Receipts(Some(replay))),
        Reason::NoOutstandingPoll,
    );
    assert_error(
        issuance.poll(&token, timestamp(234)?, &mut transport),
        Reason::Flow(FlowError::new(FlowErrorReason::DeferredPollTooEarly)),
    );
    let final_response = issuance.poll(&token, timestamp(235)?, &mut transport)?;
    assert_eq!(
        final_response.progress(),
        DeferredPollProgress::CredentialReceived
    );
    assert_eq!(final_response.attempts(), 2);
    assert!(final_response.last_pending_received_at().is_none());
    assert_eq!(transport.sends, 1);
    let recovered = issuance.restore()?;
    assert_eq!(
        recovered.into_session().state(),
        &IssuanceState::CredentialReceived
    );
    assert_error(
        issuance.poll(&token, timestamp(250)?, &mut transport),
        Reason::CredentialReceived,
    );
    assert_error(
        issuance.start(&session, timestamp(250)?),
        Reason::Storage(StorageError::new(StoreReason::RecordAlreadyExists)),
    );
    assert_eq!(transport.sends, 1);
    Ok(())
}

#[test]
fn lost_reservation_or_outcome_ack_never_authorizes_duplicate_send() -> Result<(), CaseError> {
    let session = deferred_session()?;
    let token = token_handle(&session)?;
    let binding = DeferredIssuanceId::new(BINDING)?;
    let key = key()?;

    for (lost_revision, expected_progress, sends) in [
        (2, DeferredPollProgress::ReconciliationRequired, 0),
        (3, DeferredPollProgress::CredentialReceived, 1),
    ] {
        let mut journal = Journal {
            lose_ack: Some(lost_revision),
            ..Journal::default()
        };
        install(&mut journal)?;
        let mut transport = Transport::new(&journal, Response::Credential, 130);
        {
            let mut codec = FixtureCodec(session.clone());
            let mut issuance =
                DurableDeferredIssuance::new(&binding, &key, &mut journal, &mut codec);
            let expected = if lost_revision == 2 {
                Reason::Storage(StorageError::new(StoreReason::JournalRejected))
            } else {
                Reason::ReconciliationRequired
            };
            assert_error(
                issuance.poll(&token, timestamp(130)?, &mut transport),
                expected,
            );
        }
        assert_eq!(transport.sends, sends);
        let mut journal = journal.reopened();
        let mut transport = Transport::new(&journal, Response::Credential, 200);
        let mut codec = FixtureCodec(deferred_session()?);
        let mut issuance = DurableDeferredIssuance::new(&binding, &key, &mut journal, &mut codec);
        assert_eq!(issuance.restore()?.progress(), expected_progress);
        let expected = if lost_revision == 2 {
            Reason::ReconciliationRequired
        } else {
            Reason::CredentialReceived
        };
        assert_error(
            issuance.poll(&token, timestamp(200)?, &mut transport),
            expected,
        );
        assert_eq!(transport.sends, 0);
    }
    Ok(())
}

#[test]
fn uncommitted_final_response_recovers_by_lookup_without_another_send() -> Result<(), CaseError> {
    let session = deferred_session()?;
    let token = token_handle(&session)?;
    let binding = DeferredIssuanceId::new(BINDING)?;
    let key = key()?;
    let mut journal = Journal {
        refuse_write: Some(2),
        ..Journal::default()
    };
    install(&mut journal)?;
    let mut transport = Transport::new(&journal, Response::Credential, 130);
    {
        let mut codec = FixtureCodec(session);
        let mut issuance = DurableDeferredIssuance::new(&binding, &key, &mut journal, &mut codec);
        assert_error(
            issuance.poll(&token, timestamp(130)?, &mut transport),
            Reason::ReconciliationRequired,
        );
    }
    let observed = transport.observed.take().ok_or_else(invalid_flow)?;
    let receipt =
        DeferredPollReceipt::new(observed, Response::Credential.resolve()?, timestamp(130)?);
    let mut journal = journal.reopened();
    let mut codec = FixtureCodec(deferred_session()?);
    let mut issuance = DurableDeferredIssuance::new(&binding, &key, &mut journal, &mut codec);
    let recovered = issuance.reconcile(&mut Receipts(Some(receipt)))?;
    assert_eq!(
        recovered.progress(),
        DeferredPollProgress::CredentialReceived
    );
    assert_eq!(recovered.attempts(), 1);
    assert_eq!(
        issuance.restore()?.progress(),
        DeferredPollProgress::CredentialReceived
    );
    assert_error(
        issuance.poll(&token, timestamp(200)?, &mut transport),
        Reason::CredentialReceived,
    );
    assert_eq!(transport.sends, 1);
    Ok(())
}

#[test]
fn reserve_conflict_and_oversized_body_do_not_send() -> Result<(), CaseError> {
    let session = deferred_session()?;
    let token = token_handle(&session)?;
    let binding = DeferredIssuanceId::new(BINDING)?;
    let key = key()?;
    let mut journal = Journal {
        refuse_write: Some(1),
        ..Journal::default()
    };
    install(&mut journal)?;
    let mut transport = Transport::new(&journal, Response::Credential, 130);
    let mut codec = FixtureCodec(session);
    let mut issuance = DurableDeferredIssuance::new(&binding, &key, &mut journal, &mut codec);

    transport.oversized = true;
    assert_error(
        issuance.poll(&token, timestamp(130)?, &mut transport),
        Reason::InvalidPreparedRequest,
    );
    transport.oversized = false;
    assert_error(
        issuance.poll(&token, timestamp(130)?, &mut transport),
        Reason::Storage(StorageError::new(StoreReason::RevisionConflict)),
    );
    assert_eq!(transport.sends, 0);
    assert_eq!(issuance.restore()?.attempts(), 0);
    Ok(())
}

#[test]
fn original_time_interval_and_attempt_budget_survive_reopening() -> Result<(), CaseError> {
    let session = deferred_session()?;
    let token = token_handle(&session)?;
    let binding = DeferredIssuanceId::new(BINDING)?;
    let key = key()?;
    let mut journal = Journal::default();
    install(&mut journal)?;
    let mut now = 130;
    for count in 1..=DeferredPollSchedule::MAX_ATTEMPTS {
        journal = journal.reopened();
        let received_at = now + 60;
        let mut transport = Transport::new(&journal, Response::Pending, received_at);
        let mut codec = FixtureCodec(deferred_session()?);
        let mut issuance = DurableDeferredIssuance::new(&binding, &key, &mut journal, &mut codec);

        for early in [now - 50, now - 1] {
            assert!(matches!(
                issuance.poll(&token, timestamp(early)?, &mut transport),
                Err(DeferredIssuanceError {
                    reason: Reason::Flow(_)
                }),
            ));
        }
        assert_eq!(transport.prepares, 0);
        let next = issuance.poll(&token, timestamp(now)?, &mut transport)?;
        assert_waiting(&next, count, now, received_at);
        now = received_at + 45;
    }

    for (mut journal, now) in [
        (journal.reopened(), now),
        (
            {
                let mut initial = Journal::default();
                install(&mut initial)?;
                initial.reopened()
            },
            101 + DeferredPollSchedule::MAX_WAIT_SECONDS,
        ),
    ] {
        let mut transport = Transport::new(&journal, Response::Pending, now);
        let mut codec = FixtureCodec(deferred_session()?);
        let mut issuance = DurableDeferredIssuance::new(&binding, &key, &mut journal, &mut codec);
        assert_error(
            issuance.poll(&token, timestamp(now)?, &mut transport),
            Reason::Flow(FlowError::new(FlowErrorReason::DeferredIssuanceExpired)),
        );
        assert_eq!((transport.prepares, transport.sends), (0, 0));
    }
    Ok(())
}

#[test]
fn restore_refuses_tampering_binding_substitution_and_rollback_at_current_revision(
) -> Result<(), CaseError> {
    let session = deferred_session()?;
    let token = token_handle(&session)?;
    let binding = DeferredIssuanceId::new(BINDING)?;
    let wrong_binding = DeferredIssuanceId::new([0x62; 32])?;
    let key = key()?;
    let mut journal = Journal::default();
    install(&mut journal)?;
    let mut codec = FixtureCodec(session);
    // This fixture journal returns the same stored bytes for all keys, so the
    // Wallet MAC must independently reject a cross-attempt substitution.
    assert_error(
        DurableDeferredIssuance::new(&wrong_binding, &key, &mut journal, &mut codec).restore(),
        Reason::InvalidCheckpoint,
    );
    let old_bytes = journal.current.as_ref().ok_or_else(invalid_flow)?.clone();
    let mut transport = Transport::new(&journal, Response::Pending, 190);
    DurableDeferredIssuance::new(&binding, &key, &mut journal, &mut codec).poll(
        &token,
        timestamp(130)?,
        &mut transport,
    )?;
    let current = journal.current.as_ref().ok_or_else(invalid_flow)?.clone();
    let altered_pacing = encode_checkpoint(&replace_pending_receipt_time(&current, Some(131))?)?;
    let mut tampered = current.clone();
    *tampered.last_mut().ok_or_else(invalid_flow)? ^= 1;
    for rejected in [
        old_bytes,
        tampered,
        altered_pacing,
        Zeroizing::new(vec![0xff; 1_100_000]),
    ] {
        journal.current = Some(rejected);
        assert_error(
            DurableDeferredIssuance::new(&binding, &key, &mut journal, &mut codec).restore(),
            Reason::InvalidCheckpoint,
        );
    }
    // Even a correctly sealed checkpoint cannot resume a completed
    // pending poll if its receipt time is absent or predates its dispatch.
    for rejected_time in [None, Some(129)] {
        let mut wire = replace_pending_receipt_time(&current, rejected_time)?;
        let tag = key.seal_deferred(binding.as_bytes(), &wire.state, &wire.issuance_snapshot)?;
        wire.checkpoint_tag = tag.as_slice().to_vec().into();
        journal.current = Some(encode_checkpoint(&wire)?);
        assert_error(
            DurableDeferredIssuance::new(&binding, &key, &mut journal, &mut codec).restore(),
            Reason::InvalidCheckpoint,
        );
    }
    Ok(())
}

fn replace_pending_receipt_time(
    checkpoint: &[u8],
    received_at: Option<i64>,
) -> FlowResult<pb::DeferredIssuanceCheckpointV1> {
    use reallyme_wallet_proto_codec::deferred_issuance_checkpoint::{
        decode_deferred_checkpoint, decode_deferred_poll_state, encode_deferred_poll_state,
    };

    let mut wire = decode_deferred_checkpoint(checkpoint).map_err(|_| invalid_flow())?;
    let mut state = decode_deferred_poll_state(&wire.state).map_err(|_| invalid_flow())?;
    state.last_pending_received_at_seconds = received_at;
    let mut altered_pacing = encode_deferred_poll_state(&state).map_err(|_| invalid_flow())?;
    wire.state = core::mem::take(&mut *altered_pacing).into();
    Ok(wire)
}

fn encode_checkpoint(wire: &pb::DeferredIssuanceCheckpointV1) -> FlowResult<Zeroizing<Vec<u8>>> {
    reallyme_wallet_proto_codec::deferred_issuance_checkpoint::encode_deferred_checkpoint(wire)
        .map_err(|_| invalid_flow())
}
