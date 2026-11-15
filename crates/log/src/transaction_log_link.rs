// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exact successor relation for the version-one audit chain.

const HASH_BYTES: usize = 32;

pub(super) fn transaction_log_link_matches(
    head: (u64, [u8; HASH_BYTES]),
    sequence: u64,
    previous: &[u8; HASH_BYTES],
) -> bool {
    let Some(expected_sequence) = head.0.checked_add(1) else {
        return false;
    };
    (head.0 == 0) == (head.1 == [0; HASH_BYTES])
        && sequence == expected_sequence
        && previous == &head.1
}
