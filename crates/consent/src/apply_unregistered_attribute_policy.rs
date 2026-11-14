// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Apply the Wallet Provider's policy for attributes a relying party did not register.
//!
//! ARF 3.0.0 requirement EW-DM-44-027 (legacy RPRC_21) requires the Wallet
//! Unit to warn the User when a request asks for attributes outside the
//! registration certificate, and leaves the Wallet Provider to decide, from
//! its risk analysis, which of three outcomes applies.

use reallyme_wallet_types::{AttributeName, ConsentAction, ConsentScope, DisclosurePolicyDecision};

use crate::validate_actions::MAX_CONSENT_ACTIONS;
use crate::MAX_CONSENT_SCOPE_ATTRIBUTES;
use crate::{ConsentError, ConsentErrorReason, ConsentResult};

/// Wallet Provider decision for requested attributes that are not registered.
///
/// In every mode the unregistered attributes stay available through
/// `unregistered_attributes()` so the User can be warned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnregisteredAttributePolicy {
    /// Let the User approve or reject every requested attribute, including
    /// the unregistered ones, after the warning.
    WarnAndAllowAll,
    /// Let the User approve or reject only the registered attributes. The
    /// unregistered ones are removed from the request before consent.
    RegisteredOnly,
    /// Refuse the whole presentation when any requested attribute is not
    /// registered.
    RejectRequest,
}

/// Apply `policy` to the request scope and actions.
///
/// Under `RegisteredOnly`, an action that would be left with no attributes is
/// refused rather than silently dropped, because removing an action changes
/// what the User is asked to approve. A derived-proof action that covers an
/// unregistered attribute is refused too: its derivation inputs describe the
/// whole proof and cannot be narrowed attribute by attribute.
pub(crate) fn apply_unregistered_attribute_policy(
    policy: UnregisteredAttributePolicy,
    unregistered: &[AttributeName],
    requested_scope: &mut ConsentScope,
    actions: &mut [ConsentAction],
) -> ConsentResult<DisclosurePolicyDecision> {
    // Bound the original offers before narrowing so removing claims cannot
    // hide an oversized action or trigger unbounded duplicate checks.
    if actions.len() > MAX_CONSENT_ACTIONS
        || actions
            .iter()
            .any(|action| action.scope.attributes.len() > MAX_CONSENT_SCOPE_ATTRIBUTES)
    {
        return Err(ConsentError::new(ConsentErrorReason::ScopeTooLarge));
    }
    let decision = registration_decision(policy, !unregistered.is_empty())?;
    if policy == UnregisteredAttributePolicy::RegisteredOnly && !unregistered.is_empty() {
        let requested = &requested_scope.attributes;
        // Validate before mutating any offer. In particular, narrowing must
        // not hide duplicate attributes in malformed input.
        if has_duplicates(requested)
            || actions
                .iter()
                .any(|action| has_duplicates(&action.scope.attributes))
        {
            return Err(ConsentError::new(
                ConsentErrorReason::RequestBindingMismatch,
            ));
        }
        if !can_keep_scope(requested, unregistered, false)
            || actions.iter().any(|action| {
                let binds_derivation =
                    action.derivation_id.is_some() || !action.derivation_inputs.is_empty();
                !can_keep_scope(&action.scope.attributes, unregistered, binds_derivation)
            })
        {
            return Err(ConsentError::new(
                ConsentErrorReason::AttributeNotAuthorized,
            ));
        }
        requested_scope
            .attributes
            .retain(|attribute| keep_registered(attribute, unregistered));
        for action in actions {
            action
                .scope
                .attributes
                .retain(|attribute| keep_registered(attribute, unregistered));
        }
    }
    Ok(decision)
}

fn registration_decision(
    policy: UnregisteredAttributePolicy,
    has_unregistered: bool,
) -> ConsentResult<DisclosurePolicyDecision> {
    if !has_unregistered {
        return Ok(DisclosurePolicyDecision::Allowed);
    }
    match policy {
        UnregisteredAttributePolicy::RegisteredOnly
        | UnregisteredAttributePolicy::WarnAndAllowAll => {
            Ok(DisclosurePolicyDecision::AllowedWithUnregisteredRequest)
        }
        UnregisteredAttributePolicy::RejectRequest => Err(ConsentError::new(
            ConsentErrorReason::AttributeNotAuthorized,
        )),
    }
}

fn can_keep_scope<Attribute: Eq>(
    scope: &[Attribute],
    unregistered: &[Attribute],
    binds_derivation: bool,
) -> bool {
    // A derived scope must survive intact. A disclosure scope can be narrowed
    // as long as at least one attribute remains for the holder to approve.
    if binds_derivation {
        !scope.is_empty()
            && scope
                .iter()
                .all(|attribute| keep_registered(attribute, unregistered))
    } else {
        scope
            .iter()
            .any(|attribute| keep_registered(attribute, unregistered))
    }
}

fn keep_registered<Attribute: Eq>(attribute: &Attribute, unregistered: &[Attribute]) -> bool {
    !unregistered.contains(attribute)
}

fn has_duplicates<Attribute: Eq>(mut scope: &[Attribute]) -> bool {
    while let Some((attribute, rest)) = scope.split_first() {
        if rest.contains(attribute) {
            return true;
        }
        scope = rest;
    }
    false
}

#[cfg(kani)]
#[path = "entitlement_policy_proof_tests.rs"]
mod proofs;
