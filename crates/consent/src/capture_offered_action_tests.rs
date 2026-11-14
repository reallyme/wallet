// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_wallet_types::{
    ConsentActionKind, ConsentDerivationInput, ConsentDerivationMode, ConsentPredicateOperand,
    ConsentScope,
};

use super::{
    attr, capture_for_request, capture_prepared_consent_with_store, derive_action, disclose_action,
    entitlement, id, timestamp, FixedClock, MemoryCaptureStore, TestError,
};
use crate::capture::prepare_consent_request_from_entitlement;
use crate::validate_actions::MAX_CONSENT_ACTIONS;
use crate::{ConsentErrorReason, UnregisteredAttributePolicy, MAX_CONSENT_SCOPE_ATTRIBUTES};

#[derive(Clone, Copy)]
enum Selection {
    SecondOffer,
    ReorderedScope,
    DuplicatedAttribute,
    ChangedKind,
    MixedOffers,
    ChangedOperand,
    ChangedMode,
    ReorderedInputs,
}

#[test]
fn capture_checks_the_whole_selected_action_before_claiming_consent() -> Result<(), TestError> {
    let mut relying_party = entitlement()?;
    let first_attribute = attr("age_over_18")?;
    let second_attribute = attr("resident")?;
    relying_party
        .authorized_scope
        .attributes
        .push(second_attribute.clone());
    let mut first = derive_action(18)?;
    first.scope = relying_party.authorized_scope.clone();
    first.derivation_inputs.push(ConsentDerivationInput {
        attribute: second_attribute.clone(),
        mode: ConsentDerivationMode::Reveal,
        operand: ConsentPredicateOperand::None,
    });
    let mut second = first.clone();
    second.derivation_id = Some(id("residency-proof")?);
    second.scope.attributes = vec![second_attribute.clone()];
    second.derivation_inputs.remove(0);

    for selection in [
        Selection::SecondOffer,
        Selection::ReorderedScope,
        Selection::DuplicatedAttribute,
        Selection::ChangedKind,
        Selection::MixedOffers,
        Selection::ChangedOperand,
        Selection::ChangedMode,
        Selection::ReorderedInputs,
    ] {
        let prepared = prepare_consent_request_from_entitlement(
            &relying_party,
            relying_party.authorized_scope.clone(),
            vec![first.clone(), second.clone()],
            id("capture-nonce")?,
            [7; reallyme_wallet_types::CONSENT_REQUEST_DIGEST_BYTES],
            UnregisteredAttributePolicy::RejectRequest,
            timestamp(10)?,
        )?;
        let now = timestamp(11)?;
        let mut approval = capture_for_request(&prepared, now);
        match selection {
            Selection::SecondOffer => approval.selected_action = second.clone(),
            Selection::ReorderedScope => approval.selected_action.scope.attributes.reverse(),
            Selection::DuplicatedAttribute => {
                approval.selected_action.scope.attributes = vec![first_attribute.clone(); 2];
            }
            Selection::ChangedKind => approval.selected_action.kind = ConsentActionKind::Disclose,
            Selection::MixedOffers => {
                approval.selected_action.derivation_id = second.derivation_id.clone();
            }
            Selection::ChangedOperand => {
                approval.selected_action.derivation_inputs[0].operand =
                    ConsentPredicateOperand::Threshold(21);
            }
            Selection::ChangedMode => {
                approval.selected_action.derivation_inputs[0].mode = ConsentDerivationMode::Lte;
            }
            Selection::ReorderedInputs => approval.selected_action.derivation_inputs.reverse(),
        }
        let mut store = MemoryCaptureStore::default();
        let result =
            capture_prepared_consent_with_store(prepared, approval, &FixedClock(now), &mut store);
        if matches!(
            selection,
            Selection::SecondOffer | Selection::ReorderedScope
        ) {
            assert!(result.is_ok());
            assert_eq!(store.claimed.len(), 1);
        } else {
            assert!(
                matches!(result, Err(error) if error.reason == ConsentErrorReason::RequestBindingMismatch)
            );
            assert!(store.claimed.is_empty());
        }
    }
    Ok(())
}

#[test]
fn registered_only_checks_original_action_bounds_before_narrowing() -> Result<(), TestError> {
    let relying_party = entitlement()?;
    let unregistered = attr("unregistered")?;
    let mut requested = relying_party.authorized_scope.clone();
    requested.attributes.push(unregistered.clone());
    let valid = disclose_action()?;
    let mut oversized_action = valid.clone();
    oversized_action.scope = ConsentScope {
        attributes: vec![unregistered; MAX_CONSENT_SCOPE_ATTRIBUTES + 1],
    };
    for actions in [vec![valid; MAX_CONSENT_ACTIONS + 1], vec![oversized_action]] {
        let result = prepare_consent_request_from_entitlement(
            &relying_party,
            requested.clone(),
            actions,
            id("capture-nonce")?,
            [7; reallyme_wallet_types::CONSENT_REQUEST_DIGEST_BYTES],
            UnregisteredAttributePolicy::RegisteredOnly,
            timestamp(10)?,
        );
        assert!(matches!(result, Err(error) if error.reason == ConsentErrorReason::ScopeTooLarge));
    }
    Ok(())
}
