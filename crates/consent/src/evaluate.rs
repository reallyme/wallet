// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Evaluate relying-party attribute entitlements.

use std::collections::BTreeSet;

use reallyme_wallet_types::{
    AttributeName, ConsentScope, DisclosurePolicyDecision, UnixTimestamp, VerifierEntitlement,
};

use crate::{ConsentError, ConsentErrorReason, ConsentResult};

/// Maximum attributes accepted in one authorization decision.
pub const MAX_CONSENT_SCOPE_ATTRIBUTES: usize = 128;

/// Evaluate whether an unexpired entitlement covers a requested scope.
///
/// This is a strict registration check: any requested attribute outside the
/// entitlement is refused. Consent preparation applies the Wallet Provider's
/// `UnregisteredAttributePolicy` instead, so use the prepare functions, not
/// this check, to decide whether a presentation may go ahead.
pub fn evaluate_entitlement_at(
    entitlement: &VerifierEntitlement,
    requested: &ConsentScope,
    now: UnixTimestamp,
) -> ConsentResult<DisclosurePolicyDecision> {
    validate_entitlement_scope(
        now,
        entitlement.valid_until,
        entitlement.authorized_scope.attributes.len(),
        requested.attributes.len(),
    )?;
    if unregistered_attributes(
        &entitlement.authorized_scope.attributes,
        &requested.attributes,
    )
    .next()
    .is_some()
    {
        return Err(ConsentError::new(
            ConsentErrorReason::AttributeNotAuthorized,
        ));
    }
    Ok(DisclosurePolicyDecision::Allowed)
}

/// List requested attributes the relying party did not register.
///
/// ARF 3.0.0 EW-DM-44-027 (legacy RPRC_21) requires the Wallet Unit to warn
/// the user, while asking for approval, about requested attributes the
/// relying party did not register. What happens to those attributes is the
/// Wallet Provider's `UnregisteredAttributePolicy`. Expiry, empty scopes, and
/// size bounds fail closed. The result is sorted and duplicate-free.
pub fn unregistered_requested_attributes(
    entitlement: &VerifierEntitlement,
    requested: &ConsentScope,
    now: UnixTimestamp,
) -> ConsentResult<Vec<AttributeName>> {
    validate_entitlement_scope(
        now,
        entitlement.valid_until,
        entitlement.authorized_scope.attributes.len(),
        requested.attributes.len(),
    )?;
    Ok(unregistered_attributes(
        &entitlement.authorized_scope.attributes,
        &requested.attributes,
    )
    .collect::<BTreeSet<_>>()
    .into_iter()
    .cloned()
    .collect())
}

pub(super) fn validate_entitlement_scope(
    now: UnixTimestamp,
    valid_until: UnixTimestamp,
    registered_count: usize,
    requested_count: usize,
) -> ConsentResult<()> {
    if now >= valid_until {
        return Err(ConsentError::new(ConsentErrorReason::EntitlementExpired));
    }
    if requested_count == 0 {
        return Err(ConsentError::new(ConsentErrorReason::EmptyRequestedScope));
    }
    if registered_count > MAX_CONSENT_SCOPE_ATTRIBUTES
        || requested_count > MAX_CONSENT_SCOPE_ATTRIBUTES
    {
        return Err(ConsentError::new(ConsentErrorReason::ScopeTooLarge));
    }
    Ok(())
}

pub(super) fn unregistered_attributes<'a, Attribute: Eq>(
    registered: &'a [Attribute],
    requested: &'a [Attribute],
) -> impl Iterator<Item = &'a Attribute> {
    requested
        .iter()
        .filter(|attribute| !registered.contains(attribute))
}

#[cfg(test)]
#[path = "evaluate_tests.rs"]
mod tests;
