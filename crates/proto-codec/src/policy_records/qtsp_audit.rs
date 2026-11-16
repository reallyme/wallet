// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded persistence of the Wallet-owned QTSP audit protobuf.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_types::{
    NonEmptyIdentifier, QtspDecisionRecord, UnixTimestamp, MAX_QTSP_DECISION_RECEIPT_BYTES,
    TRANSACTION_LOG_HASH_BYTES,
};
use zeroize::Zeroizing;

use crate::convert::{qtsp_decision_record_from_proto, qtsp_decision_record_to_proto};
use crate::decode::decode_message_with_limit;
use crate::encode::encode_message_with_limit;
use crate::{ProtoError, ProtoErrorReason, ProtoResult};

const SHA256_BASE64URL_BYTES: usize = 43;
const MAX_AUDIT_KEY_BYTES: usize = 512;
const MAX_AUDIT_RECORD_BYTES: usize = MAX_QTSP_DECISION_RECEIPT_BYTES + 1024;

/// Project a Wallet decision into its generated receipt-backed lookup key.
///
/// The key deliberately excludes outcome and receipt data so a conflicting
/// decision for the same Wallet Unit, kind, artifact and time cannot append separately.
pub fn qtsp_decision_audit_key(
    wallet: &NonEmptyIdentifier,
    decision: &QtspDecisionRecord,
) -> ProtoResult<pb::QtspDecisionAuditKey> {
    if decision.input_sha256_b64url.len() != SHA256_BASE64URL_BYTES {
        return Err(invalid_dto());
    }
    let mut decision = qtsp_decision_record_to_proto(decision);
    let mut key = pb::QtspDecisionAuditKey::default();
    key.wallet_instance_id = wallet.as_str().to_owned();
    key.kind = decision.kind;
    key.input_sha256_b64url = core::mem::take(&mut decision.input_sha256_b64url);
    key.decided_at = core::mem::take(&mut decision.decided_at);
    Ok(key)
}

/// Encode a bounded canonical lookup key for a receipt-backed QTSP decision.
pub fn encode_qtsp_decision_audit_key(
    key: &pb::QtspDecisionAuditKey,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    let time = key.decided_at.as_option().ok_or_else(invalid_dto)?;
    if !key.__buffa_unknown_fields.is_empty()
        || !time.__buffa_unknown_fields.is_empty()
        || key.input_sha256_b64url.len() != SHA256_BASE64URL_BYTES
        || key
            .kind
            .as_known()
            .is_none_or(|kind| kind == pb::QtspDecisionKind::QTSP_DECISION_KIND_UNSPECIFIED)
        || UnixTimestamp::from_seconds(time.seconds).is_err()
    {
        return Err(invalid_dto());
    }
    NonEmptyIdentifier::try_from(key.wallet_instance_id.as_str()).map_err(|_| invalid_dto())?;
    encode_message_with_limit(key, MAX_AUDIT_KEY_BYTES)
}

/// Encode a structurally valid protected audit message for the persistence adapter.
pub fn encode_qtsp_decision_audit_record(
    record: &pb::QtspDecisionAuditRecord,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_audit_record(record)?;
    encode_message_with_limit(record, MAX_AUDIT_RECORD_BYTES)
}

/// Decode a canonical audit message under the receipt storage limits.
///
/// This gives the caller unverified fields and opaque evidence. A Wallet
/// verifier must authenticate the receipt before the decision is used.
pub fn decode_qtsp_decision_audit_record(bytes: &[u8]) -> ProtoResult<pb::QtspDecisionAuditRecord> {
    let record = decode_message_with_limit(bytes, MAX_AUDIT_RECORD_BYTES)?;
    let canonical = encode_qtsp_decision_audit_record(&record)?;
    if canonical.as_slice() != bytes {
        return Err(invalid_dto());
    }
    Ok(record)
}

fn validate_audit_record(record: &pb::QtspDecisionAuditRecord) -> ProtoResult<()> {
    let decision = record.decision.as_option().ok_or_else(invalid_dto)?;
    if !record.__buffa_unknown_fields.is_empty()
        || !decision.__buffa_unknown_fields.is_empty()
        || decision
            .decided_at
            .as_option()
            .is_some_and(|time| !time.__buffa_unknown_fields.is_empty())
        || decision.input_sha256_b64url.len() != SHA256_BASE64URL_BYTES
        || record.policy_sha256.len() != TRANSACTION_LOG_HASH_BYTES
        || record.evidence_sha256.len() != TRANSACTION_LOG_HASH_BYTES
        || record.policy_sha256.iter().all(|byte| *byte == 0)
        || record.evidence_sha256.iter().all(|byte| *byte == 0)
        || record.signed_receipt.is_empty()
        || record.signed_receipt.len() > MAX_QTSP_DECISION_RECEIPT_BYTES
    {
        return Err(invalid_dto());
    }
    NonEmptyIdentifier::try_from(record.wallet_instance_id.as_str()).map_err(|_| invalid_dto())?;
    qtsp_decision_record_from_proto(decision).map_err(ProtoError::from)?;
    Ok(())
}

const fn invalid_dto() -> ProtoError {
    ProtoError::new(ProtoErrorReason::InvalidDto)
}
