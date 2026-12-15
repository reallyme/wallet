// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded, canonical persistence of request-bound operation outcomes.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_types::{CredentialRecordId, PresentationCopyId, RecordRevision};
use zeroize::Zeroizing;

use crate::wallet_error_envelope::validate_operation_error;
use crate::{
    decode::decode_message_with_limit, encode::encode_message_with_limit, ProtoError,
    ProtoErrorReason, ProtoResult, MAX_WALLET_PROTO_MESSAGE_BYTES,
};

/// Version of the protobuf operation-journal record.
pub const OPERATION_REPLAY_SCHEMA_VERSION: u32 = 1;
/// Fixed SHA-256 binding length for a canonical operation request.
pub const OPERATION_REPLAY_DIGEST_BYTES: usize = 32;
/// Operation response limit plus bounded protobuf record framing.
pub const MAX_OPERATION_REPLAY_RECORD_BYTES: usize = 2_097_280;

/// Encode a complete outcome or consumed-copy marker after structural validation.
pub fn encode_operation_replay_record(
    record: &pb::OperationReplayRecord,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_record(record)?;
    encode_message_with_limit(record, MAX_OPERATION_REPLAY_RECORD_BYTES)
}

/// Decode one canonical record without reconstructing an execution authorization.
pub fn decode_operation_replay_record(bytes: &[u8]) -> ProtoResult<pb::OperationReplayRecord> {
    let record = decode_message_with_limit(bytes, MAX_OPERATION_REPLAY_RECORD_BYTES)?;
    let canonical = encode_operation_replay_record(&record)?;
    if canonical.as_slice() != bytes {
        return Err(invalid());
    }
    Ok(record)
}

/// Read the original credential and revision from an authenticated import record.
/// A legacy import can still replay its SDK response, but cannot supply this binding.
pub fn committed_import_binding(
    record: &pb::OperationReplayRecord,
) -> ProtoResult<(CredentialRecordId, RecordRevision)> {
    let Some(pb::operation_replay_record::Outcome::Response(response)) = record.outcome.as_ref()
    else {
        return Err(invalid());
    };
    let Some(pb::wallet_operation_response::Outcome::Result(result)) = response.outcome.as_ref()
    else {
        return Err(invalid());
    };
    let Some(pb::wallet_operation_result::Result::ImportCredential(import)) =
        result.result.as_ref()
    else {
        return Err(invalid());
    };
    let credential_id =
        CredentialRecordId::try_from(import.credential_id.as_str()).map_err(|_| invalid())?;
    let revision = record
        .committed_credential_revision
        .as_option()
        .filter(|revision| revision.value != 0)
        .ok_or_else(invalid)?;
    Ok((credential_id, RecordRevision::new(revision.value)))
}

fn validate_record(record: &pb::OperationReplayRecord) -> ProtoResult<()> {
    if record.schema_version != OPERATION_REPLAY_SCHEMA_VERSION
        || record.request_digest.len() != OPERATION_REPLAY_DIGEST_BYTES
    {
        return Err(invalid());
    }
    if record.committed_credential_revision.as_option().is_some() {
        committed_import_binding(record)?;
    }
    match record.outcome.as_ref() {
        Some(pb::operation_replay_record::Outcome::Response(response)) => {
            if response.outcome.is_none() {
                return Err(invalid());
            }
            validate_operation_error(response)?;
            // A record's framing budget cannot enlarge the public response.
            let _ = encode_message_with_limit(response.as_ref(), MAX_WALLET_PROTO_MESSAGE_BYTES)?;
        }
        Some(pb::operation_replay_record::Outcome::ConsumedPresentationClaim(claim)) => {
            let _ = PresentationCopyId::try_from(claim.copy_id.as_str()).map_err(|_| invalid())?;
        }
        None => return Err(invalid()),
    }
    Ok(())
}

const fn invalid() -> ProtoError {
    ProtoError::new(ProtoErrorReason::InvalidDto)
}
