// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Check the wire gate before credential operations reach dispatch or the journal.

use core::mem::ManuallyDrop;

use super::{operation_is_disabled, pb};

#[kani::proof]
fn wire_never_admits_a_raw_credential_or_status_claim() {
    let is_import: bool = kani::any();
    let operation = if is_import {
        pb::PutCredentialRecordRequest::default().into()
    } else {
        pb::ApplyCredentialStatusEvidenceRequest::default().into()
    };
    // The production gate examines only the tag. These default fixtures carry
    // no sensitive data, and their generated destructors are outside this proof.
    let operation = ManuallyDrop::new(operation);
    assert!(operation_is_disabled(&operation));
    kani::cover!(is_import);
    kani::cover!(!is_import);
}
