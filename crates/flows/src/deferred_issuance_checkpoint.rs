// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Codec and trust boundary for the deferred issuance journal.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto::SecretBytes;
use reallyme_wallet_proto_codec::deferred_issuance_checkpoint::{
    decode_deferred_checkpoint, decode_deferred_poll_state, encode_deferred_checkpoint,
    encode_deferred_poll_state,
};
use reallyme_wallet_types::{
    RecordRevision, UnixTimestamp, Versioned, MAX_EXECUTION_SNAPSHOT_BYTES,
};
use zeroize::Zeroizing;

use super::{
    failure, invalid_checkpoint, DeferredIssuanceError, DeferredIssuanceErrorReason,
    DeferredIssuanceId, DeferredIssuanceSnapshotCodec, DeferredPollAttempt,
    RestoredDeferredIssuance,
};
use crate::{
    DeferredPollSchedule, IssuanceCheckpointKey, IssuanceResumeProof, IssuanceState,
    OpenId4VciIssuanceSession,
};

type Result<T> = core::result::Result<T, DeferredIssuanceError>;
const INITIAL_REVISION: u64 = 1;
const REVISIONS_PER_POLL: u64 = 2;

pub(crate) struct Checkpoint {
    pub(crate) restored: RestoredDeferredIssuance,
    snapshot: SecretBytes,
    issuance_tag: SecretBytes,
}

impl Checkpoint {
    pub(crate) fn reseal(
        self,
        binding: &DeferredIssuanceId,
        key: &IssuanceCheckpointKey,
    ) -> Result<(RestoredDeferredIssuance, Zeroizing<Vec<u8>>)> {
        let record = pack(
            binding,
            key,
            &self.restored.state,
            self.snapshot,
            self.issuance_tag,
        )?;
        Ok((self.restored, record))
    }
}

pub(crate) struct PollState {
    pub(crate) revision: RecordRevision,
    pub(crate) first_deferred_at: UnixTimestamp,
    pub(crate) last_polled_at: Option<UnixTimestamp>,
    pub(crate) last_pending_received_at: Option<UnixTimestamp>,
    pub(crate) attempts: u32,
    pub(crate) outstanding: Option<Zeroizing<[u8; 32]>>,
    pub(crate) credential_received: bool,
}

impl PollState {
    pub(crate) const fn start(first_deferred_at: UnixTimestamp) -> Self {
        Self {
            revision: RecordRevision::new(INITIAL_REVISION),
            first_deferred_at,
            last_polled_at: None,
            last_pending_received_at: None,
            attempts: 0,
            outstanding: None,
            credential_received: false,
        }
    }

    pub(crate) fn advance_revision(&mut self) -> Result<()> {
        self.revision = RecordRevision::new(
            self.revision
                .value()
                .checked_add(1)
                .ok_or_else(invalid_checkpoint)?,
        );
        Ok(())
    }

    pub(crate) fn attempt(&self, binding: &DeferredIssuanceId) -> Result<DeferredPollAttempt> {
        let digest = self
            .outstanding
            .as_ref()
            .ok_or_else(|| failure(DeferredIssuanceErrorReason::NoOutstandingPoll))?;
        Ok(DeferredPollAttempt::new(
            DeferredIssuanceId::new(*binding.as_bytes())?,
            self.attempts,
            **digest,
        ))
    }

    fn from_proto(wire: &pb::DeferredIssuancePollStateV1) -> Result<Self> {
        let state = Self {
            revision: RecordRevision::new(wire.revision),
            first_deferred_at: timestamp(wire.first_deferred_at_seconds)?,
            last_polled_at: wire.last_polled_at_seconds.map(timestamp).transpose()?,
            last_pending_received_at: wire
                .last_pending_received_at_seconds
                .map(timestamp)
                .transpose()?,
            attempts: wire.attempts,
            outstanding: if wire.outstanding_request_sha256.is_empty() {
                None
            } else {
                Some(Zeroizing::new(fixed_digest(
                    &wire.outstanding_request_sha256,
                )?))
            },
            credential_received: wire.credential_received,
        };
        state.validate()?;
        Ok(state)
    }

    fn validate(&self) -> Result<()> {
        let consistent = match self.last_polled_at {
            Some(last) => {
                self.attempts > 0
                    && self
                        .last_pending_received_at
                        .is_none_or(|received_at| received_at >= last)
                    && last
                        .as_seconds()
                        .checked_sub(self.first_deferred_at.as_seconds())
                        .is_some_and(|waited| {
                            (0..=DeferredPollSchedule::MAX_WAIT_SECONDS).contains(&waited)
                        })
            }
            None => self.attempts == 0 && self.outstanding.is_none() && !self.credential_received,
        };
        // A completed pending poll needs its authenticated receipt time.
        // Reject a missing receipt so recovery cannot admit an early poll.
        let needs_receipt =
            self.attempts > 0 && self.outstanding.is_none() && !self.credential_received;
        // There are exactly two durable revisions per poll: reservation and
        // outcome. Only the current outstanding poll lacks an outcome revision.
        let revision = u64::from(self.attempts)
            .checked_mul(REVISIONS_PER_POLL)
            .and_then(|count| count.checked_add(INITIAL_REVISION))
            .and_then(|count| count.checked_sub(u64::from(self.outstanding.is_some())))
            .ok_or_else(invalid_checkpoint)?;
        if !consistent
            || self.last_pending_received_at.is_some() != needs_receipt
            || self.attempts > DeferredPollSchedule::MAX_ATTEMPTS
            || self.revision.value() != revision
            || (self.credential_received && self.outstanding.is_some())
        {
            return Err(invalid_checkpoint());
        }
        Ok(())
    }

    fn validate_session(&self, session: &OpenId4VciIssuanceSession) -> Result<()> {
        match (
            &session.state,
            &session.deferred_issuance,
            self.credential_received,
        ) {
            (IssuanceState::Deferred, Some(_), false)
            | (IssuanceState::CredentialReceived, None, true) => Ok(()),
            _ => Err(invalid_checkpoint()),
        }
    }
}

pub(crate) fn seal(
    binding: &DeferredIssuanceId,
    key: &IssuanceCheckpointKey,
    codec: &mut dyn DeferredIssuanceSnapshotCodec,
    session: &OpenId4VciIssuanceSession,
    state: &PollState,
) -> Result<Zeroizing<Vec<u8>>> {
    state.validate_session(session)?;
    let issuance_tag = key.seal(session)?;
    let mut snapshot = codec.encode(session)?;
    validate_snapshot(&snapshot)?;
    // A committed checkpoint must be usable by the actual restore adapter.
    // Check its exact snapshot before the journal can replace the prior value.
    restore_session(key, codec, &snapshot, &issuance_tag)?;
    let snapshot = core::mem::take(&mut *snapshot).into();
    pack(
        binding,
        key,
        state,
        snapshot,
        issuance_tag.as_slice().to_vec().into(),
    )
}

pub(crate) fn open(
    binding: &DeferredIssuanceId,
    key: &IssuanceCheckpointKey,
    codec: &mut dyn DeferredIssuanceSnapshotCodec,
    record: Versioned<Zeroizing<Vec<u8>>>,
) -> Result<Checkpoint> {
    let (bytes, revision) = record.into_parts();
    let mut wire = decode_deferred_checkpoint(&bytes).map_err(|_| invalid_checkpoint())?;
    validate_snapshot(&wire.issuance_snapshot)?;
    key.verify_deferred(
        binding.as_bytes(),
        &wire.state,
        &wire.issuance_snapshot,
        &wire.checkpoint_tag,
    )
    .map_err(|_| invalid_checkpoint())?;
    let mut encoded_state =
        decode_deferred_poll_state(&wire.state).map_err(|_| invalid_checkpoint())?;
    let state = PollState::from_proto(&encoded_state)?;
    if state.revision != revision {
        return Err(invalid_checkpoint());
    }
    let session = restore_session(
        key,
        codec,
        &wire.issuance_snapshot,
        fixed_digest_ref(&encoded_state.issuance_tag)?,
    )?;
    state.validate_session(&session)?;
    Ok(Checkpoint {
        restored: RestoredDeferredIssuance { session, state },
        snapshot: core::mem::take(&mut wire.issuance_snapshot),
        issuance_tag: core::mem::take(&mut encoded_state.issuance_tag),
    })
}

fn pack(
    binding: &DeferredIssuanceId,
    key: &IssuanceCheckpointKey,
    state: &PollState,
    snapshot: SecretBytes,
    issuance_tag: SecretBytes,
) -> Result<Zeroizing<Vec<u8>>> {
    state.validate()?;
    let mut encoded_state = encode_deferred_poll_state(&pb::DeferredIssuancePollStateV1 {
        revision: state.revision.value(),
        first_deferred_at_seconds: state.first_deferred_at.as_seconds(),
        last_polled_at_seconds: state.last_polled_at.map(UnixTimestamp::as_seconds),
        last_pending_received_at_seconds: state
            .last_pending_received_at
            .map(UnixTimestamp::as_seconds),
        attempts: state.attempts,
        issuance_tag,
        outstanding_request_sha256: state
            .outstanding
            .as_ref()
            .map_or_else(SecretBytes::default, |value| {
                value.as_slice().to_vec().into()
            }),
        credential_received: state.credential_received,
    })
    .map_err(|_| invalid_checkpoint())?;
    let tag = key.seal_deferred(binding.as_bytes(), &encoded_state, &snapshot)?;
    encode_deferred_checkpoint(&pb::DeferredIssuanceCheckpointV1 {
        state: core::mem::take(&mut *encoded_state).into(),
        issuance_snapshot: snapshot,
        checkpoint_tag: tag.as_slice().to_vec().into(),
    })
    .map_err(|_| invalid_checkpoint())
}

fn restore_session(
    key: &IssuanceCheckpointKey,
    codec: &mut dyn DeferredIssuanceSnapshotCodec,
    snapshot: &[u8],
    tag: &[u8; 32],
) -> Result<OpenId4VciIssuanceSession> {
    let session = codec
        .restore(snapshot, IssuanceResumeProof::new(key, tag))
        .map_err(|_| invalid_checkpoint())?;
    IssuanceResumeProof::new(key, tag)
        .verify(&session)
        .map_err(|_| invalid_checkpoint())?;
    Ok(session)
}

fn validate_snapshot(snapshot: &[u8]) -> Result<()> {
    if snapshot.is_empty() || snapshot.len() > MAX_EXECUTION_SNAPSHOT_BYTES {
        return Err(invalid_checkpoint());
    }
    Ok(())
}

fn timestamp(seconds: i64) -> Result<UnixTimestamp> {
    UnixTimestamp::from_seconds(seconds).map_err(|_| invalid_checkpoint())
}

fn fixed_digest_ref(value: &[u8]) -> Result<&[u8; 32]> {
    value.try_into().map_err(|_| invalid_checkpoint())
}

fn fixed_digest(value: &[u8]) -> Result<[u8; 32]> {
    fixed_digest_ref(value).copied()
}
