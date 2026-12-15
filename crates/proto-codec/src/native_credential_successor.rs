// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_wallet_types::CredentialRecordId;

use crate::{credential_successor_binding::invalid, ProtoResult};

const IDEMPOTENCY_KEY_BYTES: usize = 32;
pub(crate) const MAX_REQUEST_BYTES: usize = 512;
pub(crate) const MAX_RESPONSE_BYTES: usize = 64;
pub(crate) const MAX_ELEMENT_MEMORY_BYTES: usize = 4_096;

pub(crate) fn validate_selector(
    credential_id: &str,
    expected_revision: u64,
    idempotency_key: &[u8],
) -> ProtoResult<()> {
    CredentialRecordId::try_from(credential_id).map_err(|_| invalid())?;
    if expected_revision == 0
        || expected_revision == u64::MAX
        || idempotency_key.len() != IDEMPOTENCY_KEY_BYTES
        || idempotency_key.iter().all(|byte| *byte == 0)
    {
        return Err(invalid());
    }
    Ok(())
}
