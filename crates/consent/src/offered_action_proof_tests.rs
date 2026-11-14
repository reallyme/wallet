// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Check that capture cannot combine fields from different offers.

use super::{validate_offered_action, ActionBinding, ConsentActionKind, ConsentErrorReason};

// Model the equality of each field of a derivation input independently.
type Input = (u8, u8, u8);

#[kani::proof]
#[kani::unwind(5)]
fn capture_requires_one_complete_offered_action() {
    let [a, b, c] = [1, 2, 3];
    let first_scope = [a, b];
    let second_scope = [b, c];
    let first_id = 1;
    let second_id = 2;
    let selected_id: u8 = kani::any();
    let first_inputs: [Input; 2] = [(a, 0, 18), (b, 1, 0)];
    let second_inputs: [Input; 2] = [(b, 1, 0), (c, 0, 3)];
    let selected_inputs: [Input; 2] = kani::any();
    let selected_labels: [u8; 2] = kani::any();
    let selected_scope = &selected_labels[..];
    let id = kani::any::<bool>().then_some(&selected_id);
    let uses_derivation_inputs: bool = kani::any();
    let selected_kind = match (kani::any::<bool>(), kani::any::<bool>()) {
        (false, false) => ConsentActionKind::Disclose,
        (false, true) => ConsentActionKind::Derive,
        (true, false) => ConsentActionKind::QualifiedSignature,
        (true, true) => ConsentActionKind::QualifiedSeal,
    };
    let offered = [
        ActionBinding {
            kind: ConsentActionKind::Derive,
            scope: &first_scope,
            derivation_id: Some(&first_id),
            derivation_inputs: &first_inputs,
        },
        ActionBinding {
            kind: ConsentActionKind::Derive,
            scope: &second_scope,
            derivation_id: Some(&second_id),
            derivation_inputs: &second_inputs,
        },
        ActionBinding {
            kind: ConsentActionKind::Disclose,
            scope: &first_scope,
            derivation_id: None,
            derivation_inputs: &[],
        },
    ];
    let result = validate_offered_action(
        offered,
        ActionBinding {
            kind: selected_kind,
            scope: selected_scope,
            derivation_id: id,
            derivation_inputs: if uses_derivation_inputs {
                &selected_inputs
            } else {
                &[]
            },
        },
    );
    let first_scope_matches = selected_scope == [a, b] || selected_scope == [b, a];
    let second_scope_matches = selected_scope == [b, c] || selected_scope == [c, b];
    let first_derivation_matches =
        id == Some(&first_id) && uses_derivation_inputs && selected_inputs == first_inputs;
    let second_derivation_matches =
        id == Some(&second_id) && uses_derivation_inputs && selected_inputs == second_inputs;
    let expected = match selected_kind {
        ConsentActionKind::Disclose => {
            first_scope_matches && id.is_none() && !uses_derivation_inputs
        }
        ConsentActionKind::Derive => {
            (first_scope_matches && first_derivation_matches)
                || (second_scope_matches && second_derivation_matches)
        }
        ConsentActionKind::QualifiedSignature | ConsentActionKind::QualifiedSeal => false,
    };
    assert_eq!(result.is_ok(), expected);
    if let Err(error) = result {
        assert_eq!(error.reason, ConsentErrorReason::RequestBindingMismatch);
    }
    kani::cover!(selected_kind == ConsentActionKind::Disclose && result.is_ok());
    kani::cover!(
        selected_kind == ConsentActionKind::Derive && result.is_ok() && selected_scope == [c, b]
    );
    kani::cover!(
        selected_kind == ConsentActionKind::Derive
            && result.is_err()
            && first_scope_matches
            && second_derivation_matches
            && !first_derivation_matches
    );
    kani::cover!(
        selected_kind == ConsentActionKind::Derive
            && result.is_err()
            && selected_scope == [a, a]
            && first_derivation_matches
    );
    kani::cover!(
        selected_kind == ConsentActionKind::Derive
            && result.is_err()
            && first_scope_matches
            && id == Some(&first_id)
            && uses_derivation_inputs
            && first_inputs[0] != first_inputs[1]
            && selected_inputs == [first_inputs[1], first_inputs[0]]
    );
}
