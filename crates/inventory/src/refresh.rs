// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verified successor projection for the selected Wallet inventory record.

use reallyme_wallet_types::{
    CredentialRecord, CredentialStatus, CredentialStatusEvidence, CredentialStatusEvidenceMethod,
    UnixTimestamp,
};

use crate::{
    update_status::validate_status_evidence, validate_record::validate_credential_record,
    InventoryError, InventoryErrorReason, InventoryResult,
};

/// Validate the already authenticated and sealed successor for the selected record.
/// The issuer and Holder are verified by the trusted format layer. The Wallet
/// keeps the original local identifier, archive disposition and signed
/// expiry while taking the successor's own authenticated status coordinates.
pub(crate) fn apply_verified_refresh(
    current: &CredentialRecord,
    successor: CredentialRecord,
    now: UnixTimestamp,
) -> InventoryResult<CredentialRecord> {
    let successor = apply_verified_successor(current, successor, now)?;
    if successor.issuer_valid_until() != current.issuer_valid_until() {
        return Err(invalid_refresh());
    }
    Ok(successor)
}

pub(crate) fn apply_verified_successor(
    current: &CredentialRecord,
    mut successor: CredentialRecord,
    now: UnixTimestamp,
) -> InventoryResult<CredentialRecord> {
    match current.status() {
        CredentialStatus::Active => {}
        CredentialStatus::Suspended => return Err(invalid_refresh()),
        CredentialStatus::Revoked => {
            return Err(InventoryError::new(InventoryErrorReason::CredentialRevoked));
        }
        CredentialStatus::Deleted => {
            return Err(InventoryError::new(InventoryErrorReason::CredentialDeleted));
        }
    }
    let signed_issuer = current.signed_issuer.as_ref().ok_or_else(invalid_refresh)?;
    if current.issuer_id != successor.issuer_id
        || successor.signed_issuer.as_ref() != Some(signed_issuer)
    {
        return Err(InventoryError::new(InventoryErrorReason::IssuerMismatch));
    }
    if current.id != successor.id {
        return Err(InventoryError::new(
            InventoryErrorReason::CredentialMismatch,
        ));
    }
    let previous_status = current.status_reference().ok_or_else(invalid_refresh)?;
    let successor_status = successor.status_reference().ok_or_else(invalid_refresh)?;
    if current.holder_key_handle_id.is_none()
        || current.holder_key_handle_id != successor.holder_key_handle_id
        || current.format != successor.format
        || current.encrypted_payload == successor.encrypted_payload
        || successor.status() != CredentialStatus::Active
        || (!current.is_archived() && successor.is_archived())
        || successor.received_at < current.received_at
        || successor.received_at > now
        || successor
            .issuer_valid_until()
            .is_none_or(|expiry| expiry <= now)
        || &previous_status.issuer != signed_issuer
        || &successor_status.issuer != signed_issuer
        || (previous_status.list_id == successor_status.list_id
            && previous_status.status_index == successor_status.status_index)
        || successor_status
            .last_source_issued_at()
            .is_none_or(|issued| issued > now)
    {
        return Err(invalid_refresh());
    }
    validate_credential_record(&successor)?;
    if current.is_archived() {
        successor.archive();
    }
    Ok(successor)
}

pub(crate) fn validate_refresh_evidence(
    record: &CredentialRecord,
    evidence: &CredentialStatusEvidence,
    now: UnixTimestamp,
) -> InventoryResult<()> {
    if evidence.method != CredentialStatusEvidenceMethod::IssuerRefresh
        || matches!(
            evidence.observed_status,
            CredentialStatus::Revoked | CredentialStatus::Deleted
        )
    {
        return Err(invalid_refresh());
    }
    if record.status() == CredentialStatus::Revoked {
        return Err(InventoryError::new(InventoryErrorReason::CredentialRevoked));
    }
    validate_status_evidence(record, evidence, now)
}

const fn invalid_refresh() -> InventoryError {
    InventoryError::new(InventoryErrorReason::InvalidRefreshEvidence)
}

#[cfg(test)]
#[path = "refresh_tests.rs"]
mod tests;
