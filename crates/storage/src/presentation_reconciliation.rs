// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Storage boundary for an authoritative Wallet presentation reservation.

use reallyme_wallet_lifecycle::{
    wallet_execution_input_commitment, WalletExecutionAuthorization, WalletExecutionError,
    WalletExecutionErrorReason, WalletExecutionFence, WalletExecutionGeneration,
    WalletExecutionKind,
};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::{
    convert::{transaction_log_entry_from_proto, transaction_log_entry_to_proto},
    decode::decode_presentation_reconciliation_record,
    encode::encode_presentation_reconciliation_record,
};
use reallyme_wallet_types::{
    NonEmptyIdentifier, TransactionLogEntry, TransactionLogEntryId, TransactionPurpose,
    MAX_TRANSACTION_LOG_DISCLOSED_ATTRIBUTES,
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

const PRESENTATION_AUDIT_DOMAIN: &[u8] = b"reallyme.wallet/presentation-audit/v1";

/// Host-owned lifecycle authority and protected storage for a recoverable presentation.
/// Hosted adapters must refuse standalone presentation reservations through
/// [`WalletExecutionFence::reserve_execution`].
pub trait PresentationReconciliationJournal: WalletExecutionFence {
    /// Check live authority, acquire the fresh reservation and store its exact
    /// canonical journal bytes in one durable transaction. Bind authenticated
    /// encryption to the Wallet Unit and operation ID. Cap retained records and
    /// refuse at capacity without evicting unresolved attempts.
    ///
    /// Only a newly committed reservation permits transport. Refuse exact and
    /// conflicting retries without overwriting the record. If commit is uncertain,
    /// return an error and preserve any committed state for read-only recovery.
    fn reserve_before_dispatch(
        &self,
        authorization: &WalletExecutionAuthorization,
        record: &[u8],
    ) -> Result<(), WalletExecutionError>;
}

/// Completion port for hosts that co-locate the execution fence and audit log.
/// The original durable reservation must match the complete authorization and
/// unchained entry. Commit its terminal state and chained log together. An exact
/// retry verifies both without permitting another dispatch.
pub trait PresentationCompletionStore {
    /// Finish only after authenticated acceptance, under current authority.
    fn finish_accepted(
        &self,
        authorization: &WalletExecutionAuthorization,
        entry: &TransactionLogEntry,
    ) -> Result<(), WalletExecutionError>;
}

/// Canonical lookup-only context bound to the original Wallet Unit and operation.
pub struct PresentationReconciliation {
    authorization: WalletExecutionAuthorization,
    response_uri: Zeroizing<String>,
    audit_entry: TransactionLogEntry,
}

// All owned fields wipe their sensitive data independently.
impl ZeroizeOnDrop for PresentationReconciliation {}

impl PresentationReconciliation {
    /// Decode the original protected record and check its canonical bytes and exact binding.
    /// The caller authenticates storage provenance before decoding a persisted record.
    pub fn decode_bound(
        wallet: &NonEmptyIdentifier,
        operation_id: &[u8; 32],
        canonical: &[u8],
    ) -> Result<Self, WalletExecutionError> {
        let mut record =
            decode_presentation_reconciliation_record(canonical).map_err(|_| invalid_binding())?;
        if record.wallet_instance_id != wallet.as_str()
            || record.operation_id.as_slice() != operation_id
            || record.response_uri.is_empty()
        {
            return Err(invalid_binding());
        }
        let audit = record.audit_entry.as_option().ok_or_else(invalid_binding)?;
        if audit.disclosed_attributes.len() > MAX_TRANSACTION_LOG_DISCLOSED_ATTRIBUTES {
            return Err(invalid_binding());
        }
        let audit_entry = transaction_log_entry_from_proto(audit).map_err(|_| invalid_binding())?;
        let authorization = WalletExecutionAuthorization::new(
            wallet.clone(),
            WalletExecutionGeneration::new(fixed_digest(record.execution_generation.as_slice())?)?,
            WalletExecutionKind::Presentation,
            *operation_id,
            fixed_digest(record.input_commitment.as_slice())?,
        )?;

        // Re-encode validated domain fields so unknown fields, repeated scalars
        // and alternative representations cannot acquire authority in storage.
        let encoded =
            encode_presentation_reconciliation(&authorization, &record.response_uri, &audit_entry)?;
        if encoded.as_slice() != canonical {
            return Err(invalid_binding());
        }
        Ok(Self {
            authorization,
            response_uri: core::mem::take(&mut record.response_uri).into_zeroizing(),
            audit_entry,
        })
    }

    /// Borrow the exact original authorization for storage checks.
    #[must_use]
    pub const fn authorization(&self) -> &WalletExecutionAuthorization {
        &self.authorization
    }

    /// Recover the exact authorization, verifier endpoint and audit context.
    #[must_use]
    pub fn into_parts(
        self,
    ) -> (
        WalletExecutionAuthorization,
        Zeroizing<String>,
        TransactionLogEntry,
    ) {
        (self.authorization, self.response_uri, self.audit_entry)
    }
}

/// Encode the authorized presentation's canonical recovery context before dispatch.
pub fn encode_presentation_reconciliation(
    authorization: &WalletExecutionAuthorization,
    response_uri: &str,
    audit_entry: &TransactionLogEntry,
) -> Result<Zeroizing<Vec<u8>>, WalletExecutionError> {
    if authorization.kind() != WalletExecutionKind::Presentation || response_uri.is_empty() {
        return Err(invalid_binding());
    }
    validate_audit_entry(
        audit_entry,
        authorization.wallet(),
        authorization.operation_id(),
    )?;
    let mut record = pb::PresentationReconciliationRecord::default();
    record.wallet_instance_id = authorization.wallet().as_str().to_owned().into();
    record.execution_generation = authorization.generation().as_bytes().to_vec().into();
    record.operation_id = authorization.operation_id().to_vec().into();
    record.input_commitment = authorization.input_commitment().to_vec().into();
    record.response_uri = response_uri.to_owned().into();
    record.audit_entry = transaction_log_entry_to_proto(audit_entry).into();
    encode_presentation_reconciliation_record(&record).map_err(|_| invalid_binding())
}

/// Derive the stable audit identity for the exact Wallet Unit and presentation operation.
pub fn presentation_audit_id(
    wallet: &NonEmptyIdentifier,
    operation_id: &[u8; 32],
) -> Result<TransactionLogEntryId, WalletExecutionError> {
    let digest = Zeroizing::new(wallet_execution_input_commitment(&[
        PRESENTATION_AUDIT_DOMAIN,
        wallet.as_str().as_bytes(),
        operation_id,
    ])?);
    TransactionLogEntryId::new(reallyme_codec::base64url::bytes_to_base64url(
        digest.as_slice(),
    ))
    .map_err(|_| invalid_binding())
}

fn validate_audit_entry(
    entry: &TransactionLogEntry,
    wallet: &NonEmptyIdentifier,
    operation_id: &[u8; 32],
) -> Result<(), WalletExecutionError> {
    if entry.purpose != TransactionPurpose::Presentation
        || entry.relying_party_id.is_none()
        || entry.disclosed_attributes.len() > MAX_TRANSACTION_LOG_DISCLOSED_ATTRIBUTES
        || entry.sequence != 0
        || entry.previous_entry_hash != [0; 32]
        || entry.entry_hash != [0; 32]
        || entry.id != presentation_audit_id(wallet, operation_id)?
    {
        return Err(invalid_binding());
    }
    Ok(())
}

fn fixed_digest(bytes: &[u8]) -> Result<[u8; 32], WalletExecutionError> {
    bytes.try_into().map_err(|_| invalid_binding())
}

const fn invalid_binding() -> WalletExecutionError {
    WalletExecutionError::new(WalletExecutionErrorReason::InvalidBinding)
}
