// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    assert_failure, cursor_key, execute, expect_page, pb, request, runtime, Inventory,
    ReadBehavior, SecretBytes, TestError, WireReason,
};

fn expiry_window(from: i64, before: i64) -> pb::CredentialInventoryExpiryWindow {
    pb::CredentialInventoryExpiryWindow::default()
        .with_from_inclusive(pb::UnixTimestamp { seconds: from })
        .with_before_exclusive(pb::UnixTimestamp { seconds: before })
}

#[test]
fn inventory_expiry_uses_known_issuer_deadlines_and_binds_both_cursor_bounds(
) -> Result<(), TestError> {
    let mut runtime = runtime()?;
    let mut inventory = Inventory::new()?;
    let key = cursor_key(1)?;
    let first_request = request(1, SecretBytes::default(), None)
        .with_expiry_window(expiry_window(30, 41))
        .with_local_status(pb::CredentialLifecycleStatus::Revoked);
    let first = expect_page(execute(&mut runtime, &mut inventory, &key, &first_request)?)?;
    assert_eq!(first.summaries[0].credential_id.as_str(), "cred-03");
    assert_eq!(
        first.summaries[0]
            .issuer_valid_until
            .as_option()
            .map(|time| time.seconds),
        Some(30)
    );
    assert!(!first.next_cursor.is_empty());

    let continuation = first_request.clone().with_cursor(first.next_cursor.clone());
    for changed in [expiry_window(25, 41), expiry_window(30, 40)] {
        let changed = continuation.clone().with_expiry_window(changed);
        assert_failure(
            execute(&mut runtime, &mut inventory, &key, &changed)?,
            WireReason::InvalidCursor,
        );
    }
    assert_eq!(inventory.reads, 1);
    let last = expect_page(execute(&mut runtime, &mut inventory, &key, &continuation)?)?;
    assert_eq!(last.summaries[0].credential_id.as_str(), "cred-04");
    assert!(last.next_cursor.is_empty());

    let exclusive = first_request
        .clone()
        .with_expiry_window(expiry_window(30, 40));
    let page = expect_page(execute(&mut runtime, &mut inventory, &key, &exclusive)?)?;
    assert_eq!(page.summaries[0].credential_id.as_str(), "cred-03");
    assert!(page.next_cursor.is_empty());

    let unfiltered = request(1, SecretBytes::default(), None);
    let page = expect_page(execute(&mut runtime, &mut inventory, &key, &unfiltered)?)?;
    assert_eq!(page.summaries[0].credential_id.as_str(), "cred-01");
    assert!(page.summaries[0].issuer_valid_until.as_option().is_none());

    inventory.behavior = ReadBehavior::WrongExpiry;
    assert_failure(
        execute(&mut runtime, &mut inventory, &key, &first_request)?,
        WireReason::ProviderInvalidResponse,
    );
    Ok(())
}
