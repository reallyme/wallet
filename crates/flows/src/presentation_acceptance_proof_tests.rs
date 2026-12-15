// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::acceptance_matches;

#[kani::proof]
#[kani::unwind(34)]
fn acceptance_requires_exact_operation_and_input() {
    let (expected_operation, expected_input): ([u8; 32], [u8; 32]) = kani::any();
    let (actual_operation, actual_input): ([u8; 32], [u8; 32]) = kani::any();
    let operation_matches = expected_operation == actual_operation;
    let input_matches = expected_input == actual_input;
    let accepted = acceptance_matches(
        &expected_operation,
        &expected_input,
        &actual_operation,
        &actual_input,
    );
    assert_eq!(accepted, operation_matches && input_matches);
    kani::cover!(accepted);
    kani::cover!(operation_matches && !input_matches);
    kani::cover!(!operation_matches && input_matches);
}
