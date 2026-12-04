// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{credential_inventory_schema_commitment, CredentialInventoryStorageProfile};
use crate::{StorageErrorReason, StorageResult};

#[test]
fn full_record_profile_has_a_fixed_commitment_distinct_from_the_legacy_payload() -> StorageResult<()>
{
    let actual = credential_inventory_schema_commitment(
        CredentialInventoryStorageProfile::FullRecordLocalV1,
    )?;
    assert_eq!(
        actual,
        [
            0xfb, 0x06, 0x4d, 0x9f, 0x7f, 0xff, 0x1f, 0x88, 0x63, 0xcd, 0xd5, 0x98, 0xdf, 0x37,
            0x5b, 0x4a, 0x6d, 0xf7, 0x1e, 0x29, 0x34, 0x81, 0x7f, 0xe9, 0x6e, 0xab, 0x92, 0x69,
            0x14, 0x87, 0x53, 0xbf,
        ]
    );
    let legacy =
        crypto_sha2_256::digest(b"reallyme.wallet.v1/EncryptedRecord/local-reference").into_bytes();
    assert_ne!(actual, legacy);
    Ok(())
}

#[test]
fn unspecified_inventory_profile_never_selects_a_default_schema() {
    assert!(matches!(
        credential_inventory_schema_commitment(CredentialInventoryStorageProfile::Unspecified),
        Err(error) if error.reason == StorageErrorReason::WriteRejected
    ));
}
