// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validate final disclosure against the exact scope and request approved by the holder.

use reallyme_wallet_types::{
    ConsentActionKind, ConsentDerivationMode, NonEmptyIdentifier, UnixTimestamp,
    CONSENT_REQUEST_DIGEST_BYTES,
};
use subtle::ConstantTimeEq;

use crate::{ConsentError, ConsentErrorReason, ConsentResult, MAX_CONSENT_SCOPE_ATTRIBUTES};

const SIGNER_FINGERPRINT_BYTES: usize = 32;

pub(super) struct LiveBinding<'a, Nonce = NonEmptyIdentifier> {
    pub(super) nonce: &'a Nonce,
    pub(super) request_digest: &'a [u8; CONSENT_REQUEST_DIGEST_BYTES],
    pub(super) signer_fingerprint: Option<&'a [u8; SIGNER_FINGERPRINT_BYTES]>,
}

pub(super) fn validate_live_binding<Nonce: Eq>(
    approved: LiveBinding<'_, Nonce>,
    live: LiveBinding<'_, Nonce>,
) -> ConsentResult<()> {
    if approved.nonce != live.nonce
        || !bool::from(approved.request_digest.ct_eq(live.request_digest))
    {
        return Err(ConsentError::new(
            ConsentErrorReason::RequestBindingMismatch,
        ));
    }
    // The authenticated signer is a separate commitment. A request that has
    // acquired or lost signer evidence cannot reuse earlier approval either.
    match (approved.signer_fingerprint, live.signer_fingerprint) {
        (None, None) => Ok(()),
        (Some(approved), Some(live)) if bool::from(approved.ct_eq(live)) => Ok(()),
        _ => Err(ConsentError::new(
            ConsentErrorReason::RequestBindingMismatch,
        )),
    }
}

pub(super) fn validate_receipt_context(
    now: UnixTimestamp,
    captured_at: UnixTimestamp,
    valid_until: UnixTimestamp,
    approved_digest: &[u8; CONSENT_REQUEST_DIGEST_BYTES],
    live_digest: &[u8; CONSENT_REQUEST_DIGEST_BYTES],
) -> ConsentResult<()> {
    if now < captured_at || now >= valid_until || !bool::from(approved_digest.ct_eq(live_digest)) {
        return Err(ConsentError::new(ConsentErrorReason::PolicyContextMismatch));
    }
    Ok(())
}

pub(super) fn validate_disclosed_scope<'a, Attribute: Eq + 'a>(
    disclosed: &[Attribute],
    approved: &[Attribute],
    action: ConsentActionKind,
    derivation_inputs: impl Clone + Iterator<Item = (&'a Attribute, ConsentDerivationMode)>,
) -> ConsentResult<()> {
    if disclosed.len() > MAX_CONSENT_SCOPE_ATTRIBUTES {
        return Err(ConsentError::new(ConsentErrorReason::ScopeTooLarge));
    }
    let requires_reveal = match action {
        ConsentActionKind::Disclose => false,
        ConsentActionKind::Derive => true,
        // Approval to sign or seal cannot authorize a presentation response.
        // Even an empty response would mint a disclosure capability.
        ConsentActionKind::QualifiedSignature | ConsentActionKind::QualifiedSeal => {
            return Err(ConsentError::new(
                ConsentErrorReason::FinalDisclosureOutOfScope,
            ));
        }
    };
    // Scan the bounded response in place. This avoids allocating a second
    // collection of attributes and preserves the caller's response order.
    let mut remaining = disclosed;
    while let Some((attribute, rest)) = remaining.split_first() {
        if rest.contains(attribute)
            || !approved.contains(attribute)
            || (requires_reveal
                && !derivation_inputs.clone().any(|(input, mode)| {
                    input == attribute && mode == ConsentDerivationMode::Reveal
                }))
        {
            return Err(ConsentError::new(
                ConsentErrorReason::FinalDisclosureOutOfScope,
            ));
        }
        remaining = rest;
    }
    Ok(())
}

#[cfg(kani)]
#[path = "disclosure_proof_tests.rs"]
mod proofs;
