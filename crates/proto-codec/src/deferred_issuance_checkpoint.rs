// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded wire codecs for the Wallet-owned deferred issuance journal.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_types::MAX_EXECUTION_SNAPSHOT_BYTES;
use zeroize::Zeroizing;

use crate::decode::decode_message_with_limit;
use crate::encode::encode_message_with_limit;
use crate::ProtoResult;

const STATE_BYTES: usize = 256;
/// Maximum encoded checkpoint, including the host issuance snapshot.
pub const MAX_DEFERRED_CHECKPOINT_BYTES: usize = MAX_EXECUTION_SNAPSHOT_BYTES + STATE_BYTES + 64;

/// Decode the bounded envelope before authenticating its contents.
pub fn decode_deferred_checkpoint(bytes: &[u8]) -> ProtoResult<pb::DeferredIssuanceCheckpointV1> {
    decode_message_with_limit(bytes, MAX_DEFERRED_CHECKPOINT_BYTES)
}

/// Encode the envelope without reallocating secret-bearing output buffers.
pub fn encode_deferred_checkpoint(
    message: &pb::DeferredIssuanceCheckpointV1,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    encode_message_with_limit(message, MAX_DEFERRED_CHECKPOINT_BYTES)
}

/// Decode poll state after its checkpoint has been authenticated.
pub fn decode_deferred_poll_state(bytes: &[u8]) -> ProtoResult<pb::DeferredIssuancePollStateV1> {
    decode_message_with_limit(bytes, STATE_BYTES)
}

/// Encode the poll state bytes that the checkpoint authenticates.
pub fn encode_deferred_poll_state(
    message: &pb::DeferredIssuancePollStateV1,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    encode_message_with_limit(message, STATE_BYTES)
}
