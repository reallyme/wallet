// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Apply checked credential status evidence to inventory records.

use reallyme_wallet_types::{
    CredentialRecord, CredentialStatus, CredentialStatusEvidence, CredentialStatusUpdate,
    UnixTimestamp,
};

use crate::{InventoryError, InventoryErrorReason, InventoryResult};

/// Apply externally checked status evidence to a credential record.
///
/// Wallet-core does not parse token status lists or fetch revocation data. It
/// receives evidence from the protocol/identity layer and owns the local
/// lifecycle transition rules so deleted and revoked states remain safe.
pub(crate) fn apply_status_evidence(
    record: &mut CredentialRecord,
    evidence: &CredentialStatusEvidence,
    now: UnixTimestamp,
) -> InventoryResult<CredentialStatusUpdate> {
    validate_status_evidence(record, evidence, now)?;

    record
        .commit_authenticated_status(evidence.observed_status, evidence.source_issued_at, now)
        .map_err(|_| InventoryError::new(InventoryErrorReason::InvalidStatusEvidence))
}

pub(crate) fn validate_status_evidence(
    record: &CredentialRecord,
    evidence: &CredentialStatusEvidence,
    now: UnixTimestamp,
) -> InventoryResult<()> {
    let reference = record.status_reference();
    validate_status_target(
        &record.id,
        &evidence.credential_id,
        reference.map(|reference| StatusSource {
            issuer: reference.issuer.as_str(),
            list_id: &reference.list_id,
            index: reference.status_index,
        }),
        StatusSource {
            issuer: evidence.source_issuer.as_str(),
            list_id: &evidence.source_list_id,
            index: evidence.status_index,
        },
    )?;
    validate_status_observation(
        record.status(),
        evidence.observed_status,
        reference.and_then(reallyme_wallet_types::CredentialStatusReference::last_source_issued_at),
        evidence.source_issued_at,
        evidence.checked_at,
        evidence.valid_until,
        now,
    )
}

fn validate_status_target<Id: Eq, Issuer: Eq + ?Sized>(
    expected_id: &Id,
    observed_id: &Id,
    expected: Option<StatusSource<'_, Issuer>>,
    observed: StatusSource<'_, Issuer>,
) -> InventoryResult<()> {
    if expected_id != observed_id {
        return Err(InventoryError::new(
            InventoryErrorReason::CredentialMismatch,
        ));
    }
    let expected =
        expected.ok_or_else(|| InventoryError::new(InventoryErrorReason::InvalidStatusEvidence))?;
    validate_status_source(expected, observed)
}

pub(super) struct StatusSource<'a, Issuer: ?Sized> {
    pub(super) issuer: &'a Issuer,
    pub(super) list_id: &'a [u8; 32],
    pub(super) index: u64,
}

pub(super) fn validate_status_source<Issuer: Eq + ?Sized>(
    expected: StatusSource<'_, Issuer>,
    observed: StatusSource<'_, Issuer>,
) -> InventoryResult<()> {
    if expected.issuer != observed.issuer
        || expected.list_id != observed.list_id
        || expected.index != observed.index
    {
        return Err(InventoryError::new(
            InventoryErrorReason::InvalidStatusEvidence,
        ));
    }
    Ok(())
}

fn validate_status_observation(
    current: CredentialStatus,
    observed: CredentialStatus,
    last_issued: Option<UnixTimestamp>,
    issued: UnixTimestamp,
    checked: UnixTimestamp,
    valid_until: UnixTimestamp,
    now: UnixTimestamp,
) -> InventoryResult<()> {
    if last_issued.is_some_and(|last| issued < last) {
        return Err(InventoryError::new(
            InventoryErrorReason::InvalidStatusEvidence,
        ));
    }
    if issued > checked || issued >= valid_until || checked > now || now > valid_until {
        return Err(InventoryError::new(
            InventoryErrorReason::StaleStatusEvidence,
        ));
    }
    if observed == CredentialStatus::Deleted {
        return Err(InventoryError::new(
            InventoryErrorReason::InvalidStatusEvidence,
        ));
    }
    if current == CredentialStatus::Deleted {
        return Err(InventoryError::new(InventoryErrorReason::CredentialDeleted));
    }

    Ok(())
}

#[cfg(test)]
#[path = "update_status_tests.rs"]
mod tests;

#[cfg(kani)]
#[path = "status_evidence_proof_tests.rs"]
mod proofs;
