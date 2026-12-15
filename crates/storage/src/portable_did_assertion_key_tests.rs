// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::cell::Cell;

use super::{
    pb, seal_portable_did_assertion_key, with_opened_portable_did_assertion_key, StorageError,
    StorageErrorReason, StorageResult, WalletPortableDidAssertionKeyProtector, Zeroizing,
};

#[derive(Default)]
struct DenyingProtector {
    invoked: Cell<bool>,
}

impl WalletPortableDidAssertionKeyProtector for DenyingProtector {
    fn wrap(
        &self,
        _: &pb::PortableDidAssertionKeyBindingV1,
        _: &[u8],
    ) -> StorageResult<Zeroizing<Vec<u8>>> {
        self.invoked.set(true);
        Err(StorageError::new(StorageErrorReason::WriteRejected))
    }

    fn unwrap_envelope(
        &self,
        _: &pb::PortableDidAssertionKeyBindingV1,
        _: &[u8],
    ) -> StorageResult<Zeroizing<Vec<u8>>> {
        self.invoked.set(true);
        Err(StorageError::new(StorageErrorReason::ReadRejected))
    }
}

#[test]
fn a_record_without_admitted_binding_never_reaches_key_custody() {
    let protector = DenyingProtector::default();
    let expected = pb::PortableDidAssertionKeyBindingV1::default();
    let record = pb::PortableKeyStorageRecord::default();
    let envelope = pb::PortableDidAssertionKeyEnvelopeV1::default()
        .with_binding(expected.clone())
        .with_ssi_key_set_export(vec![3; 32]);

    assert_eq!(
        seal_portable_did_assertion_key(&protector, &expected, record.clone(), envelope)
            .err()
            .map(|error| error.reason),
        Some(StorageErrorReason::WriteRejected)
    );
    let called = Cell::new(false);
    assert_eq!(
        with_opened_portable_did_assertion_key(&protector, &expected, &record, |_| {
            called.set(true);
            Ok(())
        }),
        Err(StorageError::new(StorageErrorReason::ReadRejected))
    );
    assert!(!protector.invoked.get());
    assert!(!called.get());
}
