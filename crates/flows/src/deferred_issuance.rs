// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Owns deferred poll admission, single dispatch, and response reconciliation.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
pub use reallyme_wallet_proto_codec::deferred_issuance_checkpoint::MAX_DEFERRED_CHECKPOINT_BYTES;
use reallyme_wallet_storage::{StorageError, StorageResult};
use reallyme_wallet_types::{RecordRevision, UnixTimestamp, Versioned, MAX_FLOW_EFFECT_BYTES};
use thiserror::Error;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use self::checkpoint::{open, seal, Checkpoint, PollState};
use crate::issue::record_openid4vci_deferred_credential_response;
use crate::{
    build_openid4vci_deferred_credential_request, DeferredPollSchedule, FlowError, FlowResult,
    IssuanceCheckpointKey, IssuanceResumeProof, IssuanceState, OpenId4VciAccessTokenHandle,
    OpenId4VciIssuanceSession,
};

/// Stable error at the durable deferred issuance boundary.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("deferred issuance failed: {reason}")]
pub struct DeferredIssuanceError {
    /// Category suitable for Wallet-side recovery decisions.
    pub reason: DeferredIssuanceErrorReason,
}

/// Reasons for refusing or suspending a durable poll.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum DeferredIssuanceErrorReason {
    /// The binding, checkpoint, revision or restored session failed validation.
    #[error("invalid_checkpoint")]
    InvalidCheckpoint,
    /// The offer has no installed deferred checkpoint.
    #[error("checkpoint_missing")]
    CheckpointMissing,
    /// A reservation may have reached the issuer. Only reconciliation can advance it.
    #[error("reconciliation_required")]
    ReconciliationRequired,
    /// There is no outstanding reservation to reconcile.
    #[error("no_outstanding_poll")]
    NoOutstandingPoll,
    /// The final credential response was already checkpointed.
    #[error("credential_received")]
    CredentialReceived,
    /// The prepared request body is empty or exceeds Wallet's effect bound.
    #[error("invalid_prepared_request")]
    InvalidPreparedRequest,
    /// A protocol or snapshot adapter operation failed before dispatch.
    #[error(transparent)]
    Flow(#[from] FlowError),
    /// The journal refused a read, creation, or compare-and-swap.
    #[error(transparent)]
    Storage(#[from] StorageError),
}

type Result<T> = core::result::Result<T, DeferredIssuanceError>;

#[path = "deferred_issuance_checkpoint.rs"]
mod checkpoint;
#[path = "dispatch_deferred_poll.rs"]
mod dispatch;

pub use self::dispatch::{
    DeferredPollAttempt, DeferredPollReceipt, DeferredPollReconciler,
    DurableDeferredCredentialTransport, ReceivedDeferredCredentialResponse,
};

impl From<FlowError> for DeferredIssuanceError {
    fn from(error: FlowError) -> Self {
        failure(DeferredIssuanceErrorReason::Flow(error))
    }
}

impl From<StorageError> for DeferredIssuanceError {
    fn from(error: StorageError) -> Self {
        failure(DeferredIssuanceErrorReason::Storage(error))
    }
}

pub(crate) const fn failure(reason: DeferredIssuanceErrorReason) -> DeferredIssuanceError {
    DeferredIssuanceError { reason }
}

pub(crate) const fn invalid_checkpoint() -> DeferredIssuanceError {
    failure(DeferredIssuanceErrorReason::InvalidCheckpoint)
}

fn reconciliation_required() -> DeferredIssuanceError {
    failure(DeferredIssuanceErrorReason::ReconciliationRequired)
}

impl From<DeferredIssuanceErrorReason> for pb::DeferredIssuanceErrorReason {
    fn from(reason: DeferredIssuanceErrorReason) -> Self {
        match reason {
            DeferredIssuanceErrorReason::InvalidCheckpoint => Self::InvalidCheckpoint,
            DeferredIssuanceErrorReason::CheckpointMissing => Self::CheckpointMissing,
            DeferredIssuanceErrorReason::ReconciliationRequired => Self::ReconciliationRequired,
            DeferredIssuanceErrorReason::NoOutstandingPoll => Self::NoOutstandingPoll,
            DeferredIssuanceErrorReason::CredentialReceived => Self::CredentialReceived,
            DeferredIssuanceErrorReason::InvalidPreparedRequest => Self::InvalidPreparedRequest,
            DeferredIssuanceErrorReason::Flow(_) => Self::Flow,
            DeferredIssuanceErrorReason::Storage(_) => Self::Storage,
        }
    }
}

/// Host-authenticated, stable binding for one offer attempt.
#[derive(ZeroizeOnDrop)]
pub struct DeferredIssuanceId([u8; 32]);

impl DeferredIssuanceId {
    /// Use a digest binding the Wallet Unit, principal, holder, exact launch,
    /// and attempt key. The host must preserve this binding across retries.
    pub fn new(digest: [u8; 32]) -> Result<Self> {
        if digest.iter().all(|byte| *byte == 0) {
            return Err(invalid_checkpoint());
        }
        Ok(Self(digest))
    }

    /// Opaque journal key and receipt correlation value.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Durable storage for encrypted Wallet deferred issuance checkpoints.
///
/// The host must protect checkpoint confidentiality at rest. Each operation
/// selects the same authorized Wallet Unit and attempt. Store the checkpoint
/// and its revision atomically and reject rollback of either across restarts.
/// Keep the final revision, or an equivalent tombstone that prevents creation,
/// for the lifetime of the outer attempt's replay protection.
pub trait DeferredIssuanceJournal {
    /// Atomically install revision one only if the attempt has never been
    /// initialized. For offer acceptance, use the original authenticated
    /// deferred response and have the initial dispatch journal link to this
    /// checkpoint before treating that response as resolved.
    fn create(&mut self, issuance: &DeferredIssuanceId, checkpoint: &[u8]) -> StorageResult<()>;

    /// Read the current checkpoint and revision atomically. Enforce
    /// [`MAX_DEFERRED_CHECKPOINT_BYTES`] before allocating the plaintext.
    fn read(
        &mut self,
        issuance: &DeferredIssuanceId,
    ) -> StorageResult<Option<Versioned<Zeroizing<Vec<u8>>>>>;

    /// Replace the checkpoint only if the current revision equals `expected`.
    /// Success authorizes dispatch only after the next revision is durable.
    /// Implementations must not return success for a cached or repeated CAS.
    fn compare_and_swap(
        &mut self,
        issuance: &DeferredIssuanceId,
        expected: RecordRevision,
        checkpoint: &[u8],
    ) -> StorageResult<RecordRevision>;
}

/// Adapter for the host's canonical issuance snapshot and restore inputs.
pub trait DeferredIssuanceSnapshotCodec {
    /// Encode the live session for restart using the host's issuance snapshot.
    fn encode(&mut self, session: &OpenId4VciIssuanceSession) -> FlowResult<Zeroizing<Vec<u8>>>;

    /// Restore the exact live session using the owning Wallet restore function
    /// and authenticated host inputs. This operation must perform no issuer I/O.
    fn restore(
        &mut self,
        snapshot: &[u8],
        proof: IssuanceResumeProof<'_>,
    ) -> FlowResult<OpenId4VciIssuanceSession>;
}

/// What restoring the current checkpoint permits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeferredPollProgress {
    /// The next poll may be attempted after Wallet admits its time and budget.
    Waiting,
    /// The last reservation is spent for dispatch. Its outcome needs reconciliation.
    ReconciliationRequired,
    /// The credential response was persisted and may proceed to verified import.
    CredentialReceived,
}

/// Authenticated live session and its durable poll history.
pub struct RestoredDeferredIssuance {
    pub(crate) session: OpenId4VciIssuanceSession,
    pub(crate) state: PollState,
}

impl RestoredDeferredIssuance {
    /// Current journal disposition.
    #[must_use]
    pub fn progress(&self) -> DeferredPollProgress {
        if self.state.credential_received {
            DeferredPollProgress::CredentialReceived
        } else if self.state.outstanding.is_some() {
            DeferredPollProgress::ReconciliationRequired
        } else {
            DeferredPollProgress::Waiting
        }
    }

    /// Cumulative number of consumed poll attempts.
    #[must_use]
    pub const fn attempts(&self) -> u32 {
        self.state.attempts
    }

    /// Time of the originally authenticated deferred response.
    #[must_use]
    pub const fn first_deferred_at(&self) -> UnixTimestamp {
        self.state.first_deferred_at
    }

    /// Time of the most recently admitted attempt.
    #[must_use]
    pub const fn last_polled_at(&self) -> Option<UnixTimestamp> {
        self.state.last_polled_at
    }

    /// Trusted receipt time that starts the current issuer polling interval.
    #[must_use]
    pub const fn last_pending_received_at(&self) -> Option<UnixTimestamp> {
        self.state.last_pending_received_at
    }

    /// Session for authorized continuation or verified import. Use this
    /// guard for every poll on the attempt, including after restoration.
    #[must_use]
    pub fn into_session(self) -> OpenId4VciIssuanceSession {
        self.session
    }
}

/// Wallet-owned dispatch guard for one host-authorized deferred issuance.
///
/// The host checks current holder authority before polling or reconciling and
/// again at credential import. Use trusted time for initial receipt and polls.
pub struct DurableDeferredIssuance<'a> {
    issuance: &'a DeferredIssuanceId,
    key: &'a IssuanceCheckpointKey,
    journal: &'a mut dyn DeferredIssuanceJournal,
    codec: &'a mut dyn DeferredIssuanceSnapshotCodec,
}

impl<'a> DurableDeferredIssuance<'a> {
    /// Bind the guard to its authorized offer attempt and protected providers.
    pub fn new(
        issuance: &'a DeferredIssuanceId,
        key: &'a IssuanceCheckpointKey,
        journal: &'a mut dyn DeferredIssuanceJournal,
        codec: &'a mut dyn DeferredIssuanceSnapshotCodec,
    ) -> Self {
        Self {
            issuance,
            key,
            journal,
            codec,
        }
    }

    /// Install the initial Credential Endpoint's pending response, once.
    /// Use its trusted receipt time even if the journal commit is retried
    /// later. Every subsequent poll must use this same journal entry.
    pub fn start(
        &mut self,
        session: &OpenId4VciIssuanceSession,
        first_deferred_at: UnixTimestamp,
    ) -> Result<()> {
        if session.state != IssuanceState::Deferred {
            return Err(invalid_checkpoint());
        }
        let state = PollState::start(first_deferred_at);
        let checkpoint = seal(self.issuance, self.key, self.codec, session, &state)?;
        self.journal.create(self.issuance, &checkpoint)?;
        Ok(())
    }

    /// Authenticate and restore the current session and its cumulative pacing.
    pub fn restore(&mut self) -> Result<RestoredDeferredIssuance> {
        self.load().map(|checkpoint| checkpoint.restored)
    }

    /// Admit and durably reserve one poll before sending. Any failure after
    /// reservation requires reconciliation or a read of the latest checkpoint.
    pub fn poll(
        &mut self,
        token: &OpenId4VciAccessTokenHandle,
        now: UnixTimestamp,
        transport: &mut dyn DurableDeferredCredentialTransport,
    ) -> Result<RestoredDeferredIssuance> {
        let mut checkpoint = self.load()?;
        match checkpoint.restored.progress() {
            DeferredPollProgress::Waiting => {}
            DeferredPollProgress::ReconciliationRequired => return Err(reconciliation_required()),
            DeferredPollProgress::CredentialReceived => {
                return Err(failure(DeferredIssuanceErrorReason::CredentialReceived));
            }
        }
        let session = &checkpoint.restored.session;
        token.validate_for_session(session)?;
        let deferred = session
            .deferred_issuance
            .as_ref()
            .ok_or_else(invalid_checkpoint)?;
        let state = &mut checkpoint.restored.state;
        let mut schedule = DeferredPollSchedule::restore(
            deferred.transaction_id.clone(),
            state.first_deferred_at,
            state.last_polled_at,
            state.last_pending_received_at,
            state.attempts,
        )?;
        schedule.admit(deferred.interval_seconds, now)?;

        // Response encryption remains tied to the recorded request after a
        // restart. The caller cannot weaken it when opening the poll.
        let encryption = session
            .credential_request()
            .ok_or_else(invalid_checkpoint)?
            .credential_response_encryption
            .clone();
        let request = build_openid4vci_deferred_credential_request(session, encryption)?;
        let body = transport.prepare(session, &request)?;
        if body.is_empty() || body.len() > MAX_FLOW_EFFECT_BYTES {
            return Err(failure(DeferredIssuanceErrorReason::InvalidPreparedRequest));
        }
        let digest = crypto_sha2_256::digest(&body).into_bytes();
        let prior = state.revision;
        state.advance_revision()?;
        state.attempts = schedule.attempts();
        state.last_polled_at = schedule.last_polled_at();
        state.last_pending_received_at = None;
        state.outstanding = Some(Zeroizing::new(digest));
        let attempt = state.attempt(self.issuance)?;
        let (restored, reserved) = checkpoint.reseal(self.issuance, self.key)?;
        self.replace(prior, restored.state.revision, &reserved)?;

        let receipt = transport
            .send(&restored.session, token, &attempt, &body)
            .map_err(|_| reconciliation_required())?;
        self.finish(restored, &attempt, receipt)
    }

    /// Resolve an outstanding reservation through authenticated, read-only
    /// transport evidence. An unknown or invalid outcome leaves it reserved.
    pub fn reconcile(
        &mut self,
        reconciler: &mut dyn DeferredPollReconciler,
    ) -> Result<RestoredDeferredIssuance> {
        let restored = self.restore()?;
        let attempt = restored.state.attempt(self.issuance)?;
        let receipt = reconciler
            .lookup(&restored.session, &attempt)
            .map_err(|_| reconciliation_required())?
            .ok_or_else(reconciliation_required)?;
        self.finish(restored, &attempt, receipt)
    }

    fn finish(
        &mut self,
        mut restored: RestoredDeferredIssuance,
        attempt: &DeferredPollAttempt,
        receipt: DeferredPollReceipt,
    ) -> Result<RestoredDeferredIssuance> {
        if !attempt.matches(&receipt.attempt)
            || restored
                .state
                .last_polled_at
                .is_none_or(|polled_at| receipt.received.received_at < polled_at)
        {
            return Err(reconciliation_required());
        }
        restored.session = record_openid4vci_deferred_credential_response(
            restored.session,
            receipt.received.response,
        )
        .map_err(|_| reconciliation_required())?;
        let state = &mut restored.state;
        let prior = state.revision;
        state
            .advance_revision()
            .map_err(|_| reconciliation_required())?;
        state.outstanding = None;
        state.credential_received = restored.session.state == IssuanceState::CredentialReceived;
        state.last_pending_received_at = if state.credential_received {
            None
        } else {
            Some(receipt.received.received_at)
        };
        let next = seal(
            self.issuance,
            self.key,
            self.codec,
            &restored.session,
            state,
        )
        .map_err(|_| reconciliation_required())?;
        self.replace(prior, state.revision, &next)
            .map_err(|_| reconciliation_required())?;
        Ok(restored)
    }

    fn load(&mut self) -> Result<Checkpoint> {
        let value = self
            .journal
            .read(self.issuance)?
            .ok_or_else(|| failure(DeferredIssuanceErrorReason::CheckpointMissing))?;
        open(self.issuance, self.key, self.codec, value)
    }

    fn replace(
        &mut self,
        prior: RecordRevision,
        expected_next: RecordRevision,
        checkpoint: &[u8],
    ) -> Result<()> {
        let observed = self
            .journal
            .compare_and_swap(self.issuance, prior, checkpoint)?;
        if observed != expected_next {
            return Err(invalid_checkpoint());
        }
        Ok(())
    }
}
