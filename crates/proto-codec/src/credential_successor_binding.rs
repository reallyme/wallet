// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crypto_sha2_256::SHA2_256_DIGEST_LENGTH;
use reallyme_wallet_types::{
    CredentialRecordId, KeyHandleId, NonEmptyIdentifier, MAX_SIGNED_CREDENTIAL_ISSUER_BYTES,
};

use crate::{ProtoError, ProtoErrorReason, ProtoResult};

// Bounded local identifiers, issuer audience, and exact attempt bindings.
// The signed credential and holder openings stay in protected inventory.
pub(crate) const FRAME_BYTES: usize = 4 * 1024;
pub(crate) const REFERENCE_BYTES: usize = 32;
const MIN_RETRY_BYTES: usize = 16;
const MAX_RETRY_BYTES: usize = 64;

pub(crate) struct CredentialSuccessorBinding<'a> {
    pub(crate) wallet_instance_id: &'a str,
    pub(crate) holder_key_handle_id: &'a str,
    pub(crate) credential_id: &'a str,
    pub(crate) expected_revision: u64,
    pub(crate) predecessor_sha256: &'a [u8],
    pub(crate) issuer_intent_sha256: &'a [u8],
    pub(crate) issuer_audience: &'a str,
    pub(crate) idempotency_key: &'a str,
}

impl CredentialSuccessorBinding<'_> {
    pub(crate) fn validate(&self) -> ProtoResult<()> {
        NonEmptyIdentifier::try_from(self.wallet_instance_id).map_err(|_| invalid())?;
        KeyHandleId::try_from(self.holder_key_handle_id).map_err(|_| invalid())?;
        CredentialRecordId::try_from(self.credential_id).map_err(|_| invalid())?;
        validate_digest(self.predecessor_sha256)?;
        validate_digest(self.issuer_intent_sha256)?;
        let retry = self.idempotency_key.as_bytes();
        // The issuer profile checks the exact configured audience. Preserve
        // its bytes without normalizing or interpreting a network location.
        let audience = self.issuer_audience.as_bytes();
        if self.expected_revision == 0
            || self.expected_revision == u64::MAX
            || audience.is_empty()
            || audience.len() > MAX_SIGNED_CREDENTIAL_ISSUER_BYTES
            || !audience.iter().all(u8::is_ascii_graphic)
            || !(MIN_RETRY_BYTES..=MAX_RETRY_BYTES).contains(&retry.len())
            || !retry
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(invalid());
        }
        Ok(())
    }
}

pub(crate) fn validate_digest(digest: &[u8]) -> ProtoResult<()> {
    if digest.len() != SHA2_256_DIGEST_LENGTH || digest.iter().all(|byte| *byte == 0) {
        return Err(invalid());
    }
    Ok(())
}

pub(crate) const fn invalid() -> ProtoError {
    ProtoError::new(ProtoErrorReason::InvalidDto)
}
