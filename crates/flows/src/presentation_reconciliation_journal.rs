// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Protected restart state for a fenced presentation.

use buffa::MessageField;
use reallyme_wallet_lifecycle::{
    WalletExecutionAuthorization, WalletExecutionGeneration, WalletExecutionKind,
};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1::PresentationReconciliationRecord;
use reallyme_wallet_proto_codec::{
    convert::{transaction_log_entry_from_proto, transaction_log_entry_to_proto},
    decode::decode_presentation_reconciliation_record,
    encode::encode_presentation_reconciliation_record,
};
use reallyme_wallet_types::{NonEmptyIdentifier, TransactionLogEntry, TransactionPurpose};

use super::{
    presentation_audit_id, PendingPresentation, PresentationExecutionError,
    PresentationExecutionErrorReason, PresentationExecutionResult,
};

/// Host-owned protected storage for the original dispatch context.
pub trait PresentationReconciliationJournal {
    /// Durably create the record before transport. Bind authenticated encryption
    /// to the Wallet Unit and operation ID. An exact retry may acknowledge the
    /// existing bytes. A conflicting record must never be overwritten.
    fn persist_before_dispatch(
        &mut self,
        authorization: &WalletExecutionAuthorization,
        record: &[u8],
    ) -> PresentationExecutionResult<()>;
}

pub(super) fn persist(
    journal: &mut dyn PresentationReconciliationJournal,
    authorization: &WalletExecutionAuthorization,
    endpoint: &str,
    entry: &TransactionLogEntry,
) -> PresentationExecutionResult<()> {
    validate_entry(entry, authorization.wallet(), authorization.operation_id())?;
    let mut record = PresentationReconciliationRecord::default();
    record.wallet_instance_id = authorization.wallet().as_str().to_owned().into();
    record.execution_generation = authorization.generation().as_bytes().to_vec().into();
    record.operation_id = authorization.operation_id().to_vec().into();
    record.input_commitment = authorization.input_commitment().to_vec().into();
    record.response_uri = endpoint.to_owned().into();
    record.audit_entry = MessageField::some(transaction_log_entry_to_proto(entry));
    let encoded = encode_presentation_reconciliation_record(&record).map_err(|_| rejected())?;
    journal
        .persist_before_dispatch(authorization, &encoded)
        .map_err(|_| rejected())
}

impl PendingPresentation {
    /// Restore a lookup-only handle from an authenticated journal entry.
    ///
    /// The journal owner must authenticate and decrypt the bytes against the
    /// expected Wallet Unit and operation ID before calling this method. The
    /// record has no presentation response body, so recovery cannot resend it.
    pub fn restore_from_journal(
        wallet: &NonEmptyIdentifier,
        operation_id: &[u8; 32],
        authenticated_record: &[u8],
    ) -> PresentationExecutionResult<Self> {
        let mut record = decode_presentation_reconciliation_record(authenticated_record)
            .map_err(|_| rejected())?;
        if record.wallet_instance_id != wallet.as_str()
            || record.operation_id.as_slice() != operation_id
            || record.response_uri.is_empty()
        {
            return Err(rejected());
        }
        let audit = record.audit_entry.as_option().ok_or_else(rejected)?;
        if audit.disclosed_attributes.len()
            > reallyme_wallet_log::MAX_TRANSACTION_LOG_DISCLOSED_ATTRIBUTES
        {
            return Err(rejected());
        }
        let entry = transaction_log_entry_from_proto(audit).map_err(|_| rejected())?;
        validate_entry(&entry, wallet, operation_id)?;

        let generation = WalletExecutionGeneration::new(
            record
                .execution_generation
                .as_slice()
                .try_into()
                .map_err(|_| rejected())?,
        )
        .map_err(|_| rejected())?;
        let authorization = WalletExecutionAuthorization::new(
            wallet.clone(),
            generation,
            WalletExecutionKind::Presentation,
            *operation_id,
            record
                .input_commitment
                .as_slice()
                .try_into()
                .map_err(|_| rejected())?,
        )
        .map_err(|_| rejected())?;
        Ok(Self {
            entry,
            authorization,
            endpoint: core::mem::take(&mut record.response_uri).into_zeroizing(),
        })
    }
}

fn validate_entry(
    entry: &TransactionLogEntry,
    wallet: &NonEmptyIdentifier,
    operation_id: &[u8; 32],
) -> PresentationExecutionResult<()> {
    if entry.purpose != TransactionPurpose::Presentation
        || entry.relying_party_id.is_none()
        || entry.disclosed_attributes.len()
            > reallyme_wallet_log::MAX_TRANSACTION_LOG_DISCLOSED_ATTRIBUTES
        || entry.sequence != 0
        || entry.previous_entry_hash != [0; 32]
        || entry.entry_hash != [0; 32]
        || entry.id != presentation_audit_id(wallet, operation_id).map_err(|_| rejected())?
    {
        return Err(rejected());
    }
    Ok(())
}

const fn rejected() -> PresentationExecutionError {
    PresentationExecutionError::new(PresentationExecutionErrorReason::ReconciliationJournalRejected)
}
