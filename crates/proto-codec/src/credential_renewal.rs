// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded persistence framing for one Wallet-local credential renewal attempt.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_types::UnixTimestamp;
use zeroize::Zeroizing;

use crate::convert::unix_timestamp_from_proto;
use crate::credential_successor_binding::{
    invalid, validate_digest, CredentialSuccessorBinding, FRAME_BYTES,
};
use crate::decode::decode_message_with_limit;
use crate::encode::encode_message_with_limit;
use crate::ProtoResult;
use pb::credential_renewal_checkpoint::Stage;

/// Encode an authenticated renewal checkpoint before sealing it locally.
pub fn encode_credential_renewal_checkpoint(
    checkpoint: &pb::CredentialRenewalCheckpoint,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_stage(checkpoint)?;
    encode_message_with_limit(checkpoint, FRAME_BYTES)
}

/// Decode a protected renewal checkpoint and reject ambiguous encodings.
pub fn decode_credential_renewal_checkpoint(
    bytes: &[u8],
) -> ProtoResult<pb::CredentialRenewalCheckpoint> {
    let checkpoint = decode_message_with_limit(bytes, FRAME_BYTES)?;
    if encode_credential_renewal_checkpoint(&checkpoint)?.as_slice() != bytes {
        return Err(invalid());
    }
    Ok(checkpoint)
}

/// Permit only the exact next renewal stage or a retry of the same stage.
/// This structural check does not establish authority, current validity or
/// authenticity of the recorded issuer receipt.
pub fn validate_credential_renewal_transition(
    previous: Option<&pb::CredentialRenewalCheckpoint>,
    proposed: &pb::CredentialRenewalCheckpoint,
) -> ProtoResult<()> {
    let next = validate_stage(proposed)?;
    let previous = previous.map(validate_stage).transpose()?;
    let permitted = match (previous, next) {
        (None, Stage::Prepared(_)) => true,
        (Some(Stage::Prepared(target)), Stage::Challenged(operation)) => {
            operation.target.as_option() == Some(target.as_ref())
        }
        (Some(Stage::Challenged(operation)), Stage::Committed(receipt)) => {
            receipt.operation.as_option() == Some(operation.as_ref())
        }
        (Some(current), next) => current == next,
        (None, _) => false,
    };
    if !permitted {
        return Err(invalid());
    }
    Ok(())
}

fn validate_stage(checkpoint: &pb::CredentialRenewalCheckpoint) -> ProtoResult<&Stage> {
    let stage = checkpoint.stage.as_ref().ok_or_else(invalid)?;
    match stage {
        Stage::Prepared(target) => validate_target(target)?,
        Stage::Challenged(operation) => {
            validate_operation(operation)?;
        }
        Stage::Committed(receipt) => {
            let target = validate_operation(receipt.operation.as_option().ok_or_else(invalid)?)?;
            let previous_expiry = required_time(target.predecessor_expires_at.as_option())?;
            let issued_at = required_time(receipt.issuer_committed_at.as_option())?;
            let successor_expiry = required_time(receipt.successor_expires_at.as_option())?;
            validate_digest(&receipt.successor_sha256)?;
            validate_digest(&receipt.issuer_receipt_sha256)?;
            if receipt.successor_sha256 == target.predecessor_sha256
                || receipt.committed_revision.value <= target.expected_revision.value
                || issued_at >= previous_expiry
                || successor_expiry <= previous_expiry
            {
                return Err(invalid());
            }
        }
    }
    Ok(stage)
}

fn validate_operation(
    operation: &pb::CredentialRenewalOperation,
) -> ProtoResult<&pb::CredentialRenewalTarget> {
    validate_digest(&operation.operation_reference)?;
    let target = operation.target.as_option().ok_or_else(invalid)?;
    validate_target(target)?;
    Ok(target)
}

fn validate_target(target: &pb::CredentialRenewalTarget) -> ProtoResult<()> {
    required_time(target.predecessor_expires_at.as_option())?;
    CredentialSuccessorBinding {
        wallet_instance_id: target.wallet_instance_id.as_str(),
        holder_key_handle_id: target.holder_key_handle_id.as_str(),
        credential_id: target.credential_id.as_str(),
        expected_revision: target.expected_revision.value,
        predecessor_sha256: &target.predecessor_sha256,
        issuer_intent_sha256: &target.issuer_intent_sha256,
        issuer_audience: target.issuer_audience.as_str(),
        idempotency_key: target.idempotency_key.as_str(),
    }
    .validate()
}

fn required_time(value: Option<&pb::UnixTimestamp>) -> ProtoResult<UnixTimestamp> {
    let time = unix_timestamp_from_proto(value.ok_or_else(invalid)?)?;
    if time.as_seconds() == 0 {
        return Err(invalid());
    }
    Ok(time)
}
