// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exercise the standalone contract across failed commits and fresh executors.

use std::cell::Cell;
use std::rc::Rc;

use openid4vci_proto::generated::proto::reallyme::openid4vci::v1 as vci;
use reallyme_wallet_proto_codec::{
    convert::{wallet_lifecycle_record_from_proto, ConvertError},
    credential_offer::decode_accept_credential_offer_response,
    ProtoError,
};
use reallyme_wallet_storage::{
    CredentialInventoryStore, FlowSnapshotStore, StorageResult, VersionedFlowSnapshot,
};
use reallyme_wallet_types::{
    CredentialRecord, FlowSnapshot, FlowSnapshotId, RecordRevision, Versioned, WalletTypesError,
};
use thiserror::Error;

use super::{
    encode_accept_credential_offer_request, pb, CommittedCredentialOffer,
    CredentialInventoryStorageProfile, CredentialOfferAttempt, CredentialOfferAttemptState,
    CredentialOfferAuthority, CredentialOfferError, CredentialOfferPermit, CredentialOfferResult,
    CredentialOfferStore, NativeCredentialOfferExecutor, OperationIdempotencyKey,
    OperationRequestDigest, StorageError, StorageErrorReason, WalletCredentialOfferExecutor,
    WalletLifecycleRecord,
};
use crate::types::{CredentialRecordId, KeyHandleId, NonEmptyIdentifier, UnixTimestamp};
use reallyme_wallet_proto_codec::convert::OpenId4VciIssuanceCommit;

#[path = "credential_offer_fixture_tests.rs"]
mod fixture;
use fixture::{Protocol, HOLDER, OFFER_URI, WALLET};
use pb::{
    accept_credential_offer_response::Outcome, AcceptCredentialOfferFailureReason as Failure,
    WalletErrorReason as Wallet,
};

#[derive(Debug, Error)]
enum TestError {
    #[error("protobuf fixture")]
    Proto(#[from] ProtoError),
    #[error("lifecycle fixture")]
    Convert(#[from] ConvertError),
    #[error("identifier or timestamp")]
    Types(#[from] WalletTypesError),
    #[error("storage fixture")]
    Storage(#[from] StorageError),
}

struct Authority {
    lifecycle: WalletLifecycleRecord,
    holder: KeyHandleId,
    scope: OperationRequestDigest,
    now: Rc<Cell<UnixTimestamp>>,
    expiry: UnixTimestamp,
    denied: Cell<bool>,
}

impl Authority {
    fn new() -> Result<Self, TestError> {
        let lifecycle = pb::WalletLifecycleRecord::default()
            .with_wallet_instance_id(WALLET)
            .with_state(pb::WalletLifecycleState::Active)
            .with_updated_at(pb::UnixTimestamp { seconds: 19 })
            .with_last_event(pb::WalletLifecycleEvent::CompleteProvisioning)
            .with_last_evidence(
                pb::WalletLifecycleEvidenceRecord::default()
                    .with_id("offer-evidence")
                    .with_wallet_instance_id(WALLET)
                    .with_kind(pb::WalletLifecycleEvidenceKind::Provisioning)
                    .with_event(pb::WalletLifecycleEvent::CompleteProvisioning)
                    .with_occurred_at(pb::UnixTimestamp { seconds: 19 })
                    .with_authority_id("offer-authority")
                    .with_evidence_ref("offer-grant")
                    .with_evidence_digest(vec![5; 32]),
            );
        Ok(Self {
            lifecycle: wallet_lifecycle_record_from_proto(&lifecycle)?,
            holder: KeyHandleId::try_from(HOLDER)?,
            scope: OperationRequestDigest::new([4; 32]),
            now: Rc::new(Cell::new(UnixTimestamp::from_seconds(20)?)),
            expiry: UnixTimestamp::from_seconds(300)?,
            denied: Cell::new(false),
        })
    }
}

struct Permit<'a>(&'a Authority);
impl CredentialOfferPermit for Permit<'_> {
    fn lifecycle(&self) -> &WalletLifecycleRecord {
        &self.0.lifecycle
    }
    fn holder(&self) -> &KeyHandleId {
        &self.0.holder
    }
    fn principal_scope(&self) -> &OperationRequestDigest {
        &self.0.scope
    }
    fn now(&self) -> CredentialOfferResult<UnixTimestamp> {
        Ok(self.0.now.get())
    }
    fn valid_until(&self) -> UnixTimestamp {
        self.0.expiry
    }
}

impl CredentialOfferAuthority for Authority {
    fn acquire(
        &self,
        wallet: &NonEmptyIdentifier,
    ) -> CredentialOfferResult<Box<dyn CredentialOfferPermit + '_>> {
        if self.denied.get() || wallet != self.lifecycle.wallet_instance_id() {
            return Err(CredentialOfferError::authorization_denied());
        }
        Ok(Box::new(Permit(self)))
    }
}

struct Store {
    wallet: NonEmptyIdentifier,
    attempt: Option<(OperationIdempotencyKey, OperationRequestDigest)>,
    state: CredentialOfferAttemptState,
    record: Option<CredentialRecord>,
    flow: Option<FlowSnapshot>,
    refuse_commit: bool,
    clock_at_commit: Option<(Rc<Cell<UnixTimestamp>>, UnixTimestamp)>,
    corrupt_revision: bool,
    commits: u32,
}

impl Store {
    fn new() -> Result<Self, TestError> {
        Ok(Self {
            wallet: NonEmptyIdentifier::try_from(WALLET)?,
            attempt: None,
            state: CredentialOfferAttemptState::AwaitingDecision,
            record: None,
            flow: None,
            refuse_commit: false,
            clock_at_commit: None,
            corrupt_revision: false,
            commits: 0,
        })
    }

    fn check(&self, attempt: &CredentialOfferAttempt) -> StorageResult<()> {
        let Some((key, fingerprint)) = &self.attempt else {
            return Err(StorageError::new(StorageErrorReason::RecordNotFound));
        };
        if key != &attempt.key || fingerprint != &attempt.fingerprint {
            return Err(StorageError::new(StorageErrorReason::IdempotencyConflict));
        }
        Ok(())
    }
}

fn write_refused() -> StorageError {
    StorageError::new(StorageErrorReason::WriteRejected)
}
fn absent() -> StorageError {
    StorageError::new(StorageErrorReason::RecordNotFound)
}

impl CredentialInventoryStore for Store {
    fn bound_wallet_instance_id(&self) -> &NonEmptyIdentifier {
        &self.wallet
    }
    fn storage_profile(&self) -> CredentialInventoryStorageProfile {
        CredentialInventoryStorageProfile::FullRecordLocalV1
    }
    fn create_credential_record(
        &mut self,
        _record: &CredentialRecord,
    ) -> StorageResult<RecordRevision> {
        Err(write_refused())
    }
    fn get_credential_record(
        &self,
        id: &CredentialRecordId,
    ) -> StorageResult<Versioned<CredentialRecord>> {
        let record = self
            .record
            .as_ref()
            .filter(|record| &record.id == id)
            .ok_or_else(absent)?;
        let revision = if self.corrupt_revision { 2 } else { 1 };
        Ok(Versioned::new(
            record.clone(),
            RecordRevision::new(revision),
        ))
    }
    fn compare_and_swap_credential_record(
        &mut self,
        _expected: RecordRevision,
        _record: &CredentialRecord,
    ) -> StorageResult<RecordRevision> {
        Err(write_refused())
    }
    fn delete_credential_record(
        &mut self,
        _id: &CredentialRecordId,
        _expected: RecordRevision,
    ) -> StorageResult<()> {
        Err(write_refused())
    }
}

impl FlowSnapshotStore for Store {
    fn save_flow_snapshot(
        &mut self,
        _snapshot: FlowSnapshot,
        _expected: Option<RecordRevision>,
    ) -> StorageResult<RecordRevision> {
        Err(write_refused())
    }
    fn get_flow_snapshot(&self, id: &FlowSnapshotId) -> StorageResult<VersionedFlowSnapshot> {
        let flow = self
            .flow
            .as_ref()
            .filter(|flow| &flow.id == id)
            .ok_or_else(absent)?;
        Ok(Versioned::new(flow.clone(), RecordRevision::new(1)))
    }
    fn delete_flow_snapshot(
        &mut self,
        _id: &FlowSnapshotId,
        _expected: RecordRevision,
    ) -> StorageResult<()> {
        Err(write_refused())
    }
}

impl CredentialOfferStore for Store {
    fn begin_credential_offer(
        &mut self,
        attempt: &CredentialOfferAttempt,
    ) -> StorageResult<CredentialOfferAttemptState> {
        if self.attempt.is_none() {
            self.attempt = Some((
                OperationIdempotencyKey::from_slice(attempt.key.as_bytes())?,
                OperationRequestDigest::new(*attempt.fingerprint.as_bytes()),
            ));
        }
        self.check(attempt)?;
        Ok(match &self.state {
            CredentialOfferAttemptState::AwaitingDecision => {
                CredentialOfferAttemptState::AwaitingDecision
            }
            CredentialOfferAttemptState::Rejected => CredentialOfferAttemptState::Rejected,
            CredentialOfferAttemptState::Reserved(offer) => CredentialOfferAttemptState::Reserved(
                OperationRequestDigest::new(*offer.as_bytes()),
            ),
            CredentialOfferAttemptState::Committed(receipt) => {
                CredentialOfferAttemptState::Committed(Box::new(copy_receipt(receipt)))
            }
        })
    }
    fn reject_credential_offer(&mut self, attempt: &CredentialOfferAttempt) -> StorageResult<()> {
        self.check(attempt)?;
        if !matches!(self.state, CredentialOfferAttemptState::AwaitingDecision) {
            return Err(write_refused());
        }
        self.state = CredentialOfferAttemptState::Rejected;
        Ok(())
    }
    fn reserve_credential_offer_dispatch(
        &mut self,
        attempt: &CredentialOfferAttempt,
        offer: &OperationRequestDigest,
    ) -> StorageResult<()> {
        self.check(attempt)?;
        if !matches!(self.state, CredentialOfferAttemptState::AwaitingDecision) {
            return Err(write_refused());
        }
        self.state =
            CredentialOfferAttemptState::Reserved(OperationRequestDigest::new(*offer.as_bytes()));
        Ok(())
    }
    fn commit_credential_offer(
        &mut self,
        attempt: &CredentialOfferAttempt,
        offer: &OperationRequestDigest,
        aggregate: &OpenId4VciIssuanceCommit,
        check_authority: &mut dyn FnMut() -> StorageResult<()>,
    ) -> StorageResult<CommittedCredentialOffer> {
        self.check(attempt)?;
        let [record] = aggregate.credential_records() else {
            return Err(write_refused());
        };
        if self.refuse_commit
            || !matches!(&self.state, CredentialOfferAttemptState::Reserved(resolved) if resolved == offer)
            || attempt.key.as_bytes() != aggregate.idempotency_key()
        {
            return Err(write_refused());
        }
        if let Some((clock, now)) = &self.clock_at_commit {
            clock.set(*now);
        }
        check_authority()?;
        let receipt = CommittedCredentialOffer {
            launch_fingerprint: OperationRequestDigest::new(*attempt.fingerprint.as_bytes()),
            aggregate: aggregate.clone(),
            credential_revision: RecordRevision::new(1),
            flow_revision: RecordRevision::new(1),
        };
        self.record = Some(record.clone());
        self.flow = Some(aggregate.flow_snapshot().clone());
        self.state = CredentialOfferAttemptState::Committed(Box::new(copy_receipt(&receipt)));
        self.commits += 1;
        Ok(receipt)
    }
}

fn copy_receipt(receipt: &CommittedCredentialOffer) -> CommittedCredentialOffer {
    CommittedCredentialOffer {
        launch_fingerprint: OperationRequestDigest::new(*receipt.launch_fingerprint.as_bytes()),
        aggregate: receipt.aggregate.clone(),
        credential_revision: receipt.credential_revision,
        flow_revision: receipt.flow_revision,
    }
}

fn execute(
    authority: &Authority,
    store: &mut Store,
    protocol: &mut Protocol,
    launch: &str,
) -> Result<pb::AcceptCredentialOfferResponse, TestError> {
    let offer = vci::CredentialOfferUri::default().with_payload(
        vci::credential_offer_uri::Payload::CredentialOfferUri(launch.into()),
    );
    let request = encode_accept_credential_offer_request(
        &pb::AcceptCredentialOfferRequest::default()
            .with_offer(offer)
            .with_idempotency_key(vec![3; 32]),
    )?;
    let mut executor = NativeCredentialOfferExecutor::new(
        NonEmptyIdentifier::try_from(WALLET)?,
        authority,
        store,
        protocol,
    );
    let response = executor.execute_accept_credential_offer_v1(&request)?;
    Ok(decode_accept_credential_offer_response(&response)?)
}

fn failure(response: &pb::AcceptCredentialOfferResponse, classification: Failure, reason: Wallet) {
    assert_eq!(response.failure_reason.as_known(), Some(classification));
    assert!(
        matches!(response.outcome.as_ref(), Some(Outcome::Error(error)) if error.wallet.as_option().and_then(|wallet| wallet.reason.as_known()) == Some(reason))
    );
}

fn success(response: &pb::AcceptCredentialOfferResponse) {
    assert_eq!(
        response.failure_reason.as_known(),
        Some(Failure::Unspecified)
    );
    assert!(
        matches!(response.outcome.as_ref(), Some(Outcome::Result(result)) if result.credential_id.as_str() == "issued-record")
    );
}

#[test]
fn rejects_before_any_issuer_effect_and_retains_the_exact_decision() -> Result<(), TestError> {
    let authority = Authority::new()?;
    let mut store = Store::new()?;
    let mut protocol = Protocol::default();
    authority.denied.set(true);
    failure(
        &execute(&authority, &mut store, &mut protocol, OFFER_URI)?,
        Failure::OperationFailed,
        Wallet::PolicyDenied,
    );
    assert!(store.attempt.is_none());
    assert_eq!(protocol.resolves, 0);
    authority.denied.set(false);
    protocol.reject = true;
    failure(
        &execute(&authority, &mut store, &mut protocol, OFFER_URI)?,
        Failure::UserRejected,
        Wallet::UserRejected,
    );
    protocol.reject = false;
    failure(
        &execute(&authority, &mut store, &mut protocol, OFFER_URI)?,
        Failure::UserRejected,
        Wallet::UserRejected,
    );
    failure(
        &execute(
            &authority,
            &mut store,
            &mut protocol,
            "https://issuer.example/other",
        )?,
        Failure::OperationFailed,
        Wallet::IdempotencyConflict,
    );
    assert_eq!(
        (
            protocol.resolves,
            protocol.consents,
            protocol.dispatches,
            store.commits
        ),
        (1, 1, 0, 0)
    );
    Ok(())
}

#[test]
fn uncertain_dispatch_recovers_the_original_response_and_commits_once() -> Result<(), TestError> {
    let authority = Authority::new()?;
    let mut store = Store::new()?;
    let mut protocol = Protocol::default();
    protocol.lose_response = true;
    let uncertain = execute(&authority, &mut store, &mut protocol, OFFER_URI)?;
    assert!(
        matches!(uncertain.outcome.as_ref(), Some(Outcome::Error(error)) if matches!(error.wallet.as_option().and_then(|wallet| wallet.detail.as_ref()), Some(pb::wallet_error::Detail::Flow(detail)) if detail.as_known() == Some(pb::FlowErrorReason::FLOW_ERROR_REASON_CREDENTIAL_SUBMISSION_UNCERTAIN)))
    );
    assert!(matches!(
        &store.state,
        CredentialOfferAttemptState::Reserved(_)
    ));
    protocol.withhold_reconciliation = true;
    assert_eq!(
        execute(&authority, &mut store, &mut protocol, OFFER_URI)?,
        uncertain
    );
    protocol.withhold_reconciliation = false;
    store.refuse_commit = true;
    failure(
        &execute(&authority, &mut store, &mut protocol, OFFER_URI)?,
        Failure::OperationFailed,
        Wallet::StorageUnavailable,
    );
    assert!(store.record.is_none() && store.flow.is_none());
    store.refuse_commit = false;
    success(&execute(&authority, &mut store, &mut protocol, OFFER_URI)?);
    success(&execute(&authority, &mut store, &mut protocol, OFFER_URI)?);
    assert_eq!(
        (
            protocol.resolves,
            protocol.consents,
            protocol.dispatches,
            protocol.reconciles,
            store.commits
        ),
        (1, 1, 1, 3, 1)
    );

    store.corrupt_revision = true;
    failure(
        &execute(&authority, &mut store, &mut protocol, OFFER_URI)?,
        Failure::OperationFailed,
        Wallet::InvalidCredentialReceipt,
    );
    store.corrupt_revision = false;
    authority.now.set(authority.expiry);
    failure(
        &execute(&authority, &mut store, &mut protocol, OFFER_URI)?,
        Failure::OperationFailed,
        Wallet::PolicyDenied,
    );
    assert_eq!((protocol.dispatches, store.commits), (1, 1));
    Ok(())
}

#[test]
fn requires_the_authenticated_inventory_contents_and_the_commit_guard() -> Result<(), TestError> {
    let authority = Authority::new()?;
    let mut store = Store::new()?;
    let mut protocol = Protocol::default();
    store.clock_at_commit = Some((Rc::clone(&authority.now), authority.expiry));
    failure(
        &execute(&authority, &mut store, &mut protocol, OFFER_URI)?,
        Failure::OperationFailed,
        Wallet::PolicyDenied,
    );
    assert_eq!((protocol.dispatches, store.commits), (1, 0));
    assert!(store.record.is_none() && store.flow.is_none());
    assert!(matches!(
        &store.state,
        CredentialOfferAttemptState::Reserved(_)
    ));

    let authority = Authority::new()?;
    let mut store = Store::new()?;
    let mut protocol = Protocol::default();
    success(&execute(&authority, &mut store, &mut protocol, OFFER_URI)?);
    // A substitute record with the same ID and revision is still not the
    // receipt's verified full inventory record.
    if let Some(record) = &mut store.record {
        record.encrypted_payload.ciphertext = vec![4; 16];
    }
    failure(
        &execute(&authority, &mut store, &mut protocol, OFFER_URI)?,
        Failure::OperationFailed,
        Wallet::InvalidCredentialReceipt,
    );
    assert_eq!((protocol.dispatches, store.commits), (1, 1));
    Ok(())
}
