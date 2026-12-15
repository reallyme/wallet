// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Require an active parent credential before releasing presentation material.

use reallyme_wallet_proto_codec::presentation_copy_credential_commitment;
use reallyme_wallet_types::{
    CredentialRecordId, PresentationCopyCredentialCommitment, RecordRevision,
};

use crate::{RuntimeError, RuntimeErrorReason, RuntimeResult, WalletRuntimeBackend};

/// Fail closed unless the stored credential exists and is currently active.
///
/// Archived, suspended, revoked, and deleted credentials must never yield a
/// presentation copy, whichever claim policy the request selected.
///
/// `inactive` is the reason returned when the record is missing or inactive,
/// so the caller can say whether a copy was already burned.
pub(crate) fn require_active_credential<B>(
    backend: &mut B,
    credential_id: &CredentialRecordId,
    inactive: RuntimeErrorReason,
) -> RuntimeResult<(RecordRevision, PresentationCopyCredentialCommitment)>
where
    B: WalletRuntimeBackend + ?Sized,
{
    let (record, revision) = match backend.get_credential_record(credential_id) {
        Ok(found) => found.into_parts(),
        Err(error) if error.reason == RuntimeErrorReason::RecordNotFound => {
            return Err(RuntimeError::new(inactive));
        }
        Err(error) => return Err(error),
    };
    validate_active_credential(
        credential_id,
        &record.id,
        record.is_presentation_eligible(),
        inactive,
    )?;
    let commitment = presentation_copy_credential_commitment(&record)
        .map_err(|_| RuntimeError::new(inactive))?;
    Ok((revision, commitment))
}

pub(crate) fn require_same_credential_revision(
    selected: RecordRevision,
    observed: RecordRevision,
) -> RuntimeResult<()> {
    if selected != observed {
        return Err(RuntimeError::new(RuntimeErrorReason::ClaimedCopyDiscarded));
    }
    Ok(())
}

fn validate_active_credential<Identifier: Eq>(
    requested_id: &Identifier,
    stored_id: &Identifier,
    eligible: bool,
    inactive: RuntimeErrorReason,
) -> RuntimeResult<()> {
    if stored_id != requested_id || !eligible {
        return Err(RuntimeError::new(inactive));
    }
    Ok(())
}

#[cfg(kani)]
#[path = "inventory_selection_proof_tests.rs"]
mod proofs;
