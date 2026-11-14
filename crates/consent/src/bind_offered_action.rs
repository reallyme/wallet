// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bind the holder's selected action to one complete offer.

use reallyme_wallet_types::{
    AttributeName, ConsentAction, ConsentActionKind, ConsentDerivationInput, NonEmptyIdentifier,
};

use crate::{ConsentError, ConsentErrorReason, ConsentResult, MAX_CONSENT_SCOPE_ATTRIBUTES};

pub(super) struct ActionBinding<'a, Attribute, Identifier, Input> {
    kind: ConsentActionKind,
    scope: &'a [Attribute],
    derivation_id: Option<&'a Identifier>,
    derivation_inputs: &'a [Input],
}

impl<'a> From<&'a ConsentAction>
    for ActionBinding<'a, AttributeName, NonEmptyIdentifier, ConsentDerivationInput>
{
    fn from(action: &'a ConsentAction) -> Self {
        Self {
            kind: action.kind,
            scope: &action.scope.attributes,
            derivation_id: action.derivation_id.as_ref(),
            derivation_inputs: &action.derivation_inputs,
        }
    }
}

pub(super) fn scopes_match<Attribute: Eq>(offered: &[Attribute], selected: &[Attribute]) -> bool {
    if offered.len() != selected.len() || offered.len() > MAX_CONSENT_SCOPE_ATTRIBUTES {
        return false;
    }
    // Attribute scope is a set. At equal lengths, every selected attribute
    // must be distinct and occur in the offer to identify the same set.
    let mut remaining = selected;
    while let Some((attribute, rest)) = remaining.split_first() {
        if rest.contains(attribute) || !offered.contains(attribute) {
            return false;
        }
        remaining = rest;
    }
    true
}

pub(super) fn validate_offered_action<'a, Attribute, Identifier, Input>(
    offered: impl IntoIterator<Item = ActionBinding<'a, Attribute, Identifier, Input>>,
    selected: ActionBinding<'_, Attribute, Identifier, Input>,
) -> ConsentResult<()>
where
    Attribute: Eq + 'a,
    Identifier: Eq + 'a,
    Input: Eq + 'a,
{
    // Derivation inputs match in order, including the attribute, mode and
    // operand of each input. All fields must match the same offered action.
    if offered.into_iter().any(|action| {
        action.kind == selected.kind
            && action.derivation_id == selected.derivation_id
            && action.derivation_inputs == selected.derivation_inputs
            && scopes_match(action.scope, selected.scope)
    }) {
        Ok(())
    } else {
        Err(ConsentError::new(
            ConsentErrorReason::RequestBindingMismatch,
        ))
    }
}

#[cfg(kani)]
#[path = "offered_action_proof_tests.rs"]
mod proofs;
