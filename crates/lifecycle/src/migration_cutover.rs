// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Cross-unit lifecycle cutover policy for one authoritative store.

use crypto_sha2_256::{digest, SHA2_256_DIGEST_LENGTH};
use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_wallet_types::NonEmptyIdentifier;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    apply_wallet_lifecycle_event, restore_wallet_lifecycle, LifecycleError, LifecycleErrorReason,
    LifecycleResult, WalletLifecycleEvent as Event, WalletLifecycleEvidenceKind as Kind,
    WalletLifecycleEvidenceRecord, WalletLifecycleRecord, WalletLifecycleState as State,
};

const MIGRATION_DOMAIN: &[u8] = b"reallyme.wallet/unit-migration/v1";
const MIGRATION_NONCE_BYTES: usize = 32;

/// Binds one migration attempt to the ordered source and destination Wallet Units.
#[derive(Clone, PartialEq, Eq, ZeroizeOnDrop)]
pub struct WalletMigrationBinding {
    source: NonEmptyIdentifier,
    destination: NonEmptyIdentifier,
    evidence_ref: NonEmptyIdentifier,
}

impl WalletMigrationBinding {
    /// Derives the common evidence reference from two distinct Wallet Units and a fresh nonce.
    pub fn new(
        source: NonEmptyIdentifier,
        destination: NonEmptyIdentifier,
        nonce: &[u8; MIGRATION_NONCE_BYTES],
    ) -> LifecycleResult<Self> {
        if source == destination || nonce == &[0; MIGRATION_NONCE_BYTES] {
            return Err(invalid_evidence());
        }
        // Fixed-length identity digests make the role-ordered transcript unambiguous.
        let source_digest = digest(source.as_str().as_bytes());
        let destination_digest = digest(destination.as_str().as_bytes());
        let capacity = SHA2_256_DIGEST_LENGTH
            .checked_mul(2)
            .and_then(|length| length.checked_add(MIGRATION_NONCE_BYTES))
            .and_then(|length| length.checked_add(MIGRATION_DOMAIN.len()))
            .ok_or_else(invalid_evidence)?;
        let mut transcript = Zeroizing::new(Vec::new());
        transcript
            .try_reserve_exact(capacity)
            .map_err(|_| invalid_evidence())?;
        transcript.extend_from_slice(MIGRATION_DOMAIN);
        transcript.extend_from_slice(source_digest.as_bytes());
        transcript.extend_from_slice(destination_digest.as_bytes());
        transcript.extend_from_slice(nonce);
        let evidence_ref =
            NonEmptyIdentifier::new(bytes_to_base64url(digest(&transcript).as_bytes()))
                .map_err(|_| invalid_evidence())?;
        Ok(Self {
            source,
            destination,
            evidence_ref,
        })
    }

    /// Wallet Unit that gives up its regulated operation authority.
    #[must_use]
    pub const fn source(&self) -> &NonEmptyIdentifier {
        &self.source
    }

    /// Reserved Wallet Unit receiving the authority.
    #[must_use]
    pub const fn destination(&self) -> &NonEmptyIdentifier {
        &self.destination
    }

    /// Reference bound into the authenticated reservation and both cutover evidence records.
    #[must_use]
    pub const fn evidence_ref(&self) -> &NonEmptyIdentifier {
        &self.evidence_ref
    }
}

/// Prepare both lifecycle successors for a single durable compare-and-swap transaction.
///
/// The caller supplies provider-authenticated evidence and commits both records with their
/// evidence in one transaction. A destination reserved with a portability import stays
/// inactive until that transaction commits. The source enters the irreversible withdrawal
/// path in the same commit.
pub fn prepare_wallet_migration_cutover(
    binding: &WalletMigrationBinding,
    source: &WalletLifecycleRecord,
    destination: &WalletLifecycleRecord,
    withdrawal: &WalletLifecycleEvidenceRecord,
    activation: &WalletLifecycleEvidenceRecord,
) -> LifecycleResult<(WalletLifecycleRecord, WalletLifecycleRecord)> {
    if source.wallet_instance_id() != binding.source()
        || destination.wallet_instance_id() != binding.destination()
        || source.state() != State::Active
        || !incoming_migration(destination)
    {
        return Err(invalid_transition());
    }
    let reservation = destination.last_evidence().ok_or_else(invalid_evidence)?;
    if !evidence_matches(
        binding.source(),
        binding,
        withdrawal,
        Event::BeginWithdrawal,
        Kind::Withdrawal,
    ) || !evidence_matches(
        binding.destination(),
        binding,
        activation,
        Event::CompleteMigration,
        Kind::PortabilityImport,
    ) || &reservation.evidence_ref != binding.evidence_ref()
        || withdrawal.authority_id != reservation.authority_id
        || activation.authority_id != reservation.authority_id
        || withdrawal.id == activation.id
        || activation.id == reservation.id
        || withdrawal.id == reservation.id
    {
        return Err(invalid_evidence());
    }
    if activation.occurred_at < destination.updated_at()
        || activation.occurred_at < withdrawal.occurred_at
    {
        return Err(LifecycleError::new(LifecycleErrorReason::ClockRollback));
    }

    let source = apply_wallet_lifecycle_event(
        source.clone(),
        Event::BeginWithdrawal,
        withdrawal.occurred_at,
        Some(withdrawal),
    )?;
    let destination = restore_wallet_lifecycle(
        destination.wallet_instance_id().clone(),
        State::Active,
        activation.occurred_at,
        Some(Event::CompleteMigration),
        None,
        None,
        Some(activation.clone()),
    )?;
    Ok((source, destination))
}

fn evidence_matches(
    wallet_id: &NonEmptyIdentifier,
    binding: &WalletMigrationBinding,
    evidence: &WalletLifecycleEvidenceRecord,
    event: Event,
    kind: Kind,
) -> bool {
    &evidence.wallet_instance_id == wallet_id
        && &evidence.evidence_ref == binding.evidence_ref()
        && evidence.event == event
        && evidence.kind == kind
}

pub(super) fn incoming_migration_start(
    state: State,
    event: Event,
    evidence: Option<&WalletLifecycleEvidenceRecord>,
) -> bool {
    state == State::Unprovisioned
        && event == Event::BeginMigration
        && evidence.is_some_and(|value| value.kind == Kind::PortabilityImport)
}

pub(super) fn incoming_migration(record: &WalletLifecycleRecord) -> bool {
    record.state() == State::MigrationPending
        && record.resume_state().is_none()
        && record
            .last_evidence()
            .is_some_and(|value| value.kind == Kind::PortabilityImport)
}

const fn invalid_transition() -> LifecycleError {
    LifecycleError::new(LifecycleErrorReason::InvalidTransition)
}

const fn invalid_evidence() -> LifecycleError {
    LifecycleError::new(LifecycleErrorReason::InvalidEvidence)
}

#[cfg(test)]
#[path = "migration_cutover_tests.rs"]
mod tests;
