// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Read-only support for operation records written before protobuf persistence.
//!
//! These records can include consumed-copy markers. Discarding them during an
//! upgrade could authorize a second execution or release a copy a second time.
//! New records are always written with the versioned protobuf contract.

use crate::{
    OperationRequestDigest, RuntimeError, RuntimeErrorReason, OPERATION_IDEMPOTENCY_KEY_LENGTH,
};
use reallyme_wallet_types::PresentationCopyId;

pub(super) const REPLAY_RECORD_MAGIC: &[u8; 8] = b"RMWRP001";
pub(super) const ONCE_ONLY_REPLAY_MAGIC: &[u8; 8] = b"RMWRP002";
pub(super) const REPLAY_RECORD_HEADER_BYTES: usize =
    REPLAY_RECORD_MAGIC.len() + OPERATION_IDEMPOTENCY_KEY_LENGTH;
const ONCE_ONLY_ID_LENGTH_BYTES: usize = 2;

pub(crate) enum ReplayRecord<'a> {
    Response(&'a [u8]),
    OnceOnlyClaim,
}

pub(crate) fn decode_replay_record<'a>(
    record: &'a [u8],
    expected_digest: &OperationRequestDigest,
) -> Result<ReplayRecord<'a>, RuntimeError> {
    if record.len() <= REPLAY_RECORD_HEADER_BYTES
        || record.get(REPLAY_RECORD_MAGIC.len()..REPLAY_RECORD_HEADER_BYTES)
            != Some(expected_digest.as_bytes())
    {
        return Err(RuntimeError::new(
            RuntimeErrorReason::IdempotencyStoreRejected,
        ));
    }
    match record.get(..REPLAY_RECORD_MAGIC.len()) {
        Some(magic) if magic == REPLAY_RECORD_MAGIC => record
            .get(REPLAY_RECORD_HEADER_BYTES..)
            .map(ReplayRecord::Response)
            .ok_or(RuntimeError::new(
                RuntimeErrorReason::IdempotencyStoreRejected,
            )),
        Some(magic) if magic == ONCE_ONLY_REPLAY_MAGIC => {
            let length_end = REPLAY_RECORD_HEADER_BYTES
                .checked_add(ONCE_ONLY_ID_LENGTH_BYTES)
                .ok_or(RuntimeError::new(
                    RuntimeErrorReason::IdempotencyStoreRejected,
                ))?;
            let length_bytes: [u8; ONCE_ONLY_ID_LENGTH_BYTES] = record
                .get(REPLAY_RECORD_HEADER_BYTES..length_end)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(RuntimeError::new(
                    RuntimeErrorReason::IdempotencyStoreRejected,
                ))?;
            let id_length = usize::from(u16::from_le_bytes(length_bytes));
            let id_bytes = record.get(length_end..).ok_or(RuntimeError::new(
                RuntimeErrorReason::IdempotencyStoreRejected,
            ))?;
            if id_bytes.len() != id_length || id_bytes.is_empty() {
                return Err(RuntimeError::new(
                    RuntimeErrorReason::IdempotencyStoreRejected,
                ));
            }
            let id = core::str::from_utf8(id_bytes)
                .map_err(|_| RuntimeError::new(RuntimeErrorReason::IdempotencyStoreRejected))?;
            let _validated = PresentationCopyId::new(id.to_owned())
                .map_err(|_| RuntimeError::new(RuntimeErrorReason::IdempotencyStoreRejected))?;
            Ok(ReplayRecord::OnceOnlyClaim)
        }
        _ => Err(RuntimeError::new(
            RuntimeErrorReason::IdempotencyStoreRejected,
        )),
    }
}
