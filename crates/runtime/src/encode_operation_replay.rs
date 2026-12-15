// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bind canonical protobuf journal records to the exact operation being retried.

use buffa::MessageField;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::{
    decode::decode_wallet_operation_response,
    operation_replay::{
        decode_operation_replay_record, encode_operation_replay_record,
        OPERATION_REPLAY_SCHEMA_VERSION,
    },
};
use zeroize::Zeroizing;

use crate::{OperationRequestDigest, RecordRevision, RuntimeError, RuntimeErrorReason};

#[path = "decode_previous_operation_replay.rs"]
mod previous;

pub(crate) fn claimed_copy_id(response: &pb::WalletOperationResponse) -> Option<&str> {
    let pb::wallet_operation_response::Outcome::Result(result) = response.outcome.as_ref()? else {
        return None;
    };
    let pb::wallet_operation_result::Result::ClaimPresentationCopy(claim) =
        result.result.as_ref()?
    else {
        return None;
    };
    claim.copy.as_option().map(|copy| copy.id.as_str())
}

pub(crate) fn encode_once_only_replay_record(
    request_digest: &OperationRequestDigest,
    copy_id: &str,
) -> Result<Zeroizing<Vec<u8>>, RuntimeError> {
    let claim = pb::ConsumedPresentationClaim {
        copy_id: copy_id.into(),
    };
    let record = pb::OperationReplayRecord {
        schema_version: OPERATION_REPLAY_SCHEMA_VERSION,
        request_digest: request_digest.as_bytes().to_vec().into(),
        outcome: Some(claim.into()),
        committed_credential_revision: Default::default(),
    };
    encode_operation_replay_record(&record).map_err(|_| rejected())
}

pub(crate) fn encode_replay_record(
    request_digest: &OperationRequestDigest,
    response: &[u8],
    committed_credential_revision: Option<RecordRevision>,
) -> Result<Zeroizing<Vec<u8>>, RuntimeError> {
    let response = decode_wallet_operation_response(response).map_err(|_| rejected())?;
    let record = pb::OperationReplayRecord {
        schema_version: OPERATION_REPLAY_SCHEMA_VERSION,
        request_digest: request_digest.as_bytes().to_vec().into(),
        outcome: Some(response.into()),
        committed_credential_revision: MessageField::from(committed_credential_revision.map(
            |revision| pb::RecordRevision {
                value: revision.value(),
            },
        )),
    };
    encode_operation_replay_record(&record).map_err(|_| rejected())
}

pub(crate) enum ReplayRecord<'a> {
    Response(&'a [u8]),
    ProtobufResponse(pb::WalletOperationResponse),
    OnceOnlyClaim,
}

pub(crate) fn decode_replay_record<'a>(
    record: &'a [u8],
    expected_digest: &OperationRequestDigest,
) -> Result<ReplayRecord<'a>, RuntimeError> {
    if record.starts_with(previous::REPLAY_RECORD_MAGIC)
        || record.starts_with(previous::ONCE_ONLY_REPLAY_MAGIC)
    {
        return previous::decode_replay_record(record, expected_digest).map(
            |outcome| match outcome {
                previous::ReplayRecord::Response(response) => ReplayRecord::Response(response),
                previous::ReplayRecord::OnceOnlyClaim => ReplayRecord::OnceOnlyClaim,
            },
        );
    }
    let mut decoded = decode_operation_replay_record(record).map_err(|_| rejected())?;
    if decoded.request_digest.as_slice() != expected_digest.as_bytes() {
        return Err(rejected());
    }
    match decoded.outcome.as_mut() {
        Some(pb::operation_replay_record::Outcome::Response(response)) => Ok(
            ReplayRecord::ProtobufResponse(core::mem::take(response.as_mut())),
        ),
        Some(pb::operation_replay_record::Outcome::ConsumedPresentationClaim(_)) => {
            Ok(ReplayRecord::OnceOnlyClaim)
        }
        None => Err(rejected()),
    }
}

const fn rejected() -> RuntimeError {
    RuntimeError::new(RuntimeErrorReason::IdempotencyStoreRejected)
}

#[cfg(test)]
#[path = "operation_replay_tests.rs"]
mod tests;

#[cfg(kani)]
#[path = "operation_replay_proof_tests.rs"]
mod proofs;
