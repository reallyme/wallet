// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::previous::{
    decode_replay_record, ReplayRecord, REPLAY_RECORD_HEADER_BYTES, REPLAY_RECORD_MAGIC,
};
use crate::{OperationRequestDigest, OPERATION_IDEMPOTENCY_KEY_LENGTH};

#[kani::proof]
#[kani::unwind(48)]
fn replay_response_requires_the_exact_request_digest_and_record_type() {
    let (stored_digest, requested_digest): (
        [u8; OPERATION_IDEMPOTENCY_KEY_LENGTH],
        [u8; OPERATION_IDEMPOTENCY_KEY_LENGTH],
    ) = kani::any();
    let magic: [u8; REPLAY_RECORD_MAGIC.len()] = kani::any();
    let payload: u8 = kani::any();
    let length = kani::any_where(|&length: &usize| length <= REPLAY_RECORD_HEADER_BYTES + 1);

    // A one-byte payload suffices to verify the ordinary replay record.
    // Even the correct terminal-claim header requires two length bytes
    // and a nonempty identifier, so it cannot expose this payload.
    let mut bytes = [payload; REPLAY_RECORD_HEADER_BYTES + 1];
    let (header, _) = bytes.split_at_mut(REPLAY_RECORD_HEADER_BYTES);
    let (magic_bytes, digest_bytes) = header.split_at_mut(REPLAY_RECORD_MAGIC.len());
    magic_bytes.copy_from_slice(&magic);
    digest_bytes.copy_from_slice(&stored_digest);
    let expected =
        &magic == REPLAY_RECORD_MAGIC && stored_digest == requested_digest && length == bytes.len();
    let digest = OperationRequestDigest::new(requested_digest);
    let decoded = decode_replay_record(&bytes[..length], &digest);
    assert_eq!(decoded.is_ok(), expected);
    if let Ok(ReplayRecord::Response(response)) = decoded {
        assert_eq!(response, [payload]);
    } else {
        assert!(!expected);
    }
    kani::cover!(expected);
    kani::cover!(&magic == REPLAY_RECORD_MAGIC && stored_digest != requested_digest);
    kani::cover!(&magic == REPLAY_RECORD_MAGIC && length == REPLAY_RECORD_HEADER_BYTES);
}
