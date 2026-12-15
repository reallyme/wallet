// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::transaction_log_link_matches;

#[kani::proof]
fn transaction_log_requires_exact_sequence_and_predecessor() {
    let head_sequence: u64 = kani::any();
    let head_hash: [u8; 32] = kani::any();
    let sequence: u64 = kani::any();
    let previous: [u8; 32] = kani::any();
    let admitted = transaction_log_link_matches((head_sequence, head_hash), sequence, &previous);
    let follows = sequence
        .checked_sub(1)
        .is_some_and(|before| before == head_sequence);
    let well_formed_head = (head_sequence == 0) == (head_hash == [0; 32]);
    assert_eq!(
        admitted,
        follows && previous == head_hash && well_formed_head
    );
    kani::cover!(admitted && head_sequence == 0);
    kani::cover!(admitted && head_sequence > 0);
    kani::cover!(!admitted && head_sequence == u64::MAX);
}
