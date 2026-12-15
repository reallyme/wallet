// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded persistence framing for one Wallet-local credential refresh attempt.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use zeroize::Zeroizing;

use crate::credential_successor_binding::{
    invalid, validate_digest, CredentialSuccessorBinding, FRAME_BYTES, REFERENCE_BYTES,
};
use crate::decode::decode_message_with_limit;
use crate::encode::encode_message_with_limit;
use crate::ProtoResult;
use pb::credential_refresh_checkpoint::Stage;

/// Encode a validated checkpoint before sealing it to its installation.
pub fn encode_credential_refresh_checkpoint(
    checkpoint: &pb::CredentialRefreshCheckpoint,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_stage(checkpoint)?;
    encode_message_with_limit(checkpoint, FRAME_BYTES)
}

/// Decode a previously authenticated checkpoint. Reject ambiguous encodings,
/// including duplicate fields that could otherwise replace a durable stage.
pub fn decode_credential_refresh_checkpoint(
    bytes: &[u8],
) -> ProtoResult<pb::CredentialRefreshCheckpoint> {
    let checkpoint = decode_message_with_limit(bytes, FRAME_BYTES)?;
    if encode_credential_refresh_checkpoint(&checkpoint)?.as_slice() != bytes {
        return Err(invalid());
    }
    Ok(checkpoint)
}

/// Check a proposed write against the authenticated prior stage inside the
/// provider transaction. An identical retry is allowed, including after commit.
/// This does not verify the issuer signature or confer holder authorization.
pub fn validate_credential_refresh_transition(
    previous: Option<&pb::CredentialRefreshCheckpoint>,
    proposed: &pb::CredentialRefreshCheckpoint,
) -> ProtoResult<()> {
    let next = validate_stage(proposed)?;
    let prior = previous.map(validate_stage).transpose()?;
    let permitted = match (prior, next) {
        (None, Stage::Prepared(_)) => true,
        (Some(Stage::Prepared(target)), Stage::Challenged(operation)) => {
            operation.target.as_option() == Some(target.as_ref())
        }
        (Some(Stage::Challenged(operation)), Stage::Committed(commit)) => {
            commit.operation.as_option() == Some(operation.as_ref())
        }
        (Some(current), proposed) => current == proposed,
        (None, _) => false,
    };
    if !permitted {
        return Err(invalid());
    }
    Ok(())
}

fn validate_stage(checkpoint: &pb::CredentialRefreshCheckpoint) -> ProtoResult<&Stage> {
    let stage = checkpoint.stage.as_ref().ok_or_else(invalid)?;
    match stage {
        Stage::Prepared(target) => validate_target(target)?,
        Stage::Challenged(operation) => validate_operation(operation)?,
        Stage::Committed(commit) => {
            let operation = commit.operation.as_option().ok_or_else(invalid)?;
            validate_operation(operation)?;
            let target = operation.target.as_option().ok_or_else(invalid)?;
            validate_digest(&commit.successor_sha256)?;
            validate_digest(&commit.issuer_receipt_sha256)?;
            if commit.successor_sha256 == target.predecessor_sha256
                || commit.committed_revision.value <= target.expected_revision.value
            {
                return Err(invalid());
            }
        }
    }
    Ok(stage)
}

fn validate_operation(operation: &pb::CredentialRefreshOperation) -> ProtoResult<()> {
    if operation.operation_reference.len() != REFERENCE_BYTES {
        return Err(invalid());
    }
    validate_target(operation.target.as_option().ok_or_else(invalid)?)
}

fn validate_target(target: &pb::CredentialRefreshTarget) -> ProtoResult<()> {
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
