// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wire fixtures and negative decode coverage for the inventory list contract.

use buffa::{Message, MessageField};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::{
    convert::credential_format_to_proto,
    credential_inventory_list::{
        decode_inventory_cursor_payload, decode_list_credential_summaries_request,
        decode_list_credential_summaries_response, encode_inventory_cursor_payload,
        encode_inventory_cursor_scope, encode_list_credential_summaries_request,
        encode_list_credential_summaries_response, MAX_CREDENTIAL_INVENTORY_CURSOR_BYTES,
        MAX_CREDENTIAL_INVENTORY_LIST_RESPONSE_BYTES, MAX_CREDENTIAL_INVENTORY_PAGE_SIZE,
    },
    ProtoErrorReason, ProtoResult,
};
use reallyme_wallet_types::{CredentialFormat, MAX_SAFE_UNIX_TIMESTAMP_SECONDS};

use pb::list_credential_summaries_response::Outcome;

#[test]
fn empty_inventory_and_typed_failure_have_distinct_stable_wire_encodings() -> ProtoResult<()> {
    let request = pb::ListCredentialSummariesRequest {
        page_size: 1,
        cursor: Default::default(),
        format: None,
        local_status: None,
        expiry_window: MessageField::none(),
    };
    let bytes = encode_list_credential_summaries_request(&request)?;
    assert_eq!(bytes.as_slice(), &[0x08, 0x01]);
    assert_eq!(decode_list_credential_summaries_request(&bytes)?, request);

    for (outcome, wire) in [
        (
            Outcome::from(pb::CredentialInventoryPage::default()),
            [0x0a, 0x00],
        ),
        (
            Outcome::Error(pb::CredentialInventoryListErrorReason::InventoryChanged.into()),
            [0x10, 0x05],
        ),
    ] {
        let response = pb::ListCredentialSummariesResponse {
            outcome: Some(outcome),
        };
        let bytes = encode_list_credential_summaries_response(&response)?;
        assert_eq!(bytes.as_slice(), &wire);
        assert_eq!(decode_list_credential_summaries_response(&bytes)?, response);
    }
    Ok(())
}

#[test]
fn only_the_explicit_local_revoked_status_is_a_valid_selector() -> ProtoResult<()> {
    use pb::CredentialLifecycleStatus as Status;

    let mut request = pb::ListCredentialSummariesRequest::default()
        .with_page_size(1_u32)
        .with_local_status(Status::Revoked);
    let bytes = encode_list_credential_summaries_request(&request)?;
    assert_eq!(bytes.as_slice(), &[0x08, 0x01, 0x20, 0x03]);
    assert_eq!(decode_list_credential_summaries_request(&bytes)?, request);

    for invalid in [
        Status::Unspecified.into(),
        Status::Active.into(),
        Status::Suspended.into(),
        Status::Deleted.into(),
        buffa::EnumValue::Unknown(i32::MAX),
    ] {
        request.local_status = Some(invalid);
        assert!(
            matches!(encode_list_credential_summaries_request(&request), Err(error)
            if error.reason == ProtoErrorReason::InvalidDto)
        );
        assert!(
            matches!(decode_list_credential_summaries_request(&request.encode_to_vec()), Err(error)
            if error.reason == ProtoErrorReason::InvalidDto)
        );
    }
    Ok(())
}

#[test]
fn expiry_window_requires_two_increasing_bounded_timestamps() -> ProtoResult<()> {
    let from = pb::UnixTimestamp {
        seconds: MAX_SAFE_UNIX_TIMESTAMP_SECONDS - 1,
    };
    let before = pb::UnixTimestamp {
        seconds: MAX_SAFE_UNIX_TIMESTAMP_SECONDS,
    };
    let valid = pb::CredentialInventoryExpiryWindow::default()
        .with_from_inclusive(from.clone())
        .with_before_exclusive(before.clone());
    let request = pb::ListCredentialSummariesRequest::default()
        .with_page_size(u32::from(MAX_CREDENTIAL_INVENTORY_PAGE_SIZE))
        .with_cursor(vec![1; MAX_CREDENTIAL_INVENTORY_CURSOR_BYTES])
        .with_format(credential_format_to_proto(CredentialFormat::Mdoc))
        .with_local_status(pb::CredentialLifecycleStatus::Revoked)
        .with_expiry_window(valid.clone());
    let wire = encode_list_credential_summaries_request(&request)?;
    assert_eq!(decode_list_credential_summaries_request(&wire)?, request);
    let mut scope = pb::CredentialInventoryCursorScope::default()
        .with_wallet_instance_sha256(vec![1; 32])
        .with_holder_key_handle_sha256(vec![2; 32])
        .with_grant_scope(vec![3; 32])
        .with_page_size(request.page_size)
        .with_format(credential_format_to_proto(CredentialFormat::Mdoc))
        .with_local_status(pb::CredentialLifecycleStatus::Revoked);
    let unfiltered_expiry = encode_inventory_cursor_scope(&scope)?;
    scope.expiry_window = MessageField::some(valid.clone());
    assert_ne!(encode_inventory_cursor_scope(&scope)?, unfiltered_expiry);

    let absent_from =
        pb::CredentialInventoryExpiryWindow::default().with_before_exclusive(before.clone());
    let absent_before = pb::CredentialInventoryExpiryWindow::default().with_from_inclusive(from);
    for invalid in [
        absent_from,
        absent_before,
        valid.clone().with_from_inclusive(before),
        valid
            .clone()
            .with_from_inclusive(pb::UnixTimestamp { seconds: -1 }),
        valid.with_before_exclusive(pb::UnixTimestamp { seconds: 0 }),
    ] {
        let request = request.clone().with_expiry_window(invalid);
        assert!(
            matches!(encode_list_credential_summaries_request(&request), Err(error)
            if error.reason == ProtoErrorReason::InvalidDto)
        );
        assert!(
            matches!(decode_list_credential_summaries_request(&request.encode_to_vec()), Err(error)
            if error.reason == ProtoErrorReason::InvalidDto)
        );
    }
    Ok(())
}

#[test]
fn rejects_invalid_summary_order_status_and_continuation() {
    let summary = pb::CredentialInventorySummary {
        credential_id: "fixture".into(),
        format: credential_format_to_proto(CredentialFormat::Mdoc).into(),
        status: pb::CredentialLifecycleStatus::Active.into(),
        received_at: MessageField::some(pb::UnixTimestamp { seconds: 1 }),
        issuer_valid_until: MessageField::none(),
    };
    let mut duplicate = pb::CredentialInventoryPage::default();
    duplicate.summaries.push(summary.clone());
    duplicate.summaries.push(summary.clone());

    let mut deleted = pb::CredentialInventoryPage::default();
    let mut tombstone = summary;
    tombstone.status = pb::CredentialLifecycleStatus::Deleted.into();
    deleted.summaries.push(tombstone);

    for page in [
        duplicate,
        deleted,
        pb::CredentialInventoryPage {
            next_cursor: vec![1].into(),
            summaries: Default::default(),
        },
    ] {
        let response = pb::ListCredentialSummariesResponse {
            outcome: Some(page.into()),
        };
        assert!(
            matches!(decode_list_credential_summaries_response(&response.encode_to_vec()),
            Err(error) if error.reason == ProtoErrorReason::InvalidDto)
        );
    }
    assert!(
        matches!(decode_list_credential_summaries_response(&[0x10, 0]),
        Err(error) if error.reason == ProtoErrorReason::InvalidDto)
    );
}

#[test]
fn empty_submessage_amplification_is_rejected_by_the_decode_budget() {
    let mut page = pb::CredentialInventoryPage::default();
    for _ in 0..1024 {
        page.summaries
            .push(pb::CredentialInventorySummary::default());
    }
    let response = pb::ListCredentialSummariesResponse {
        outcome: Some(page.into()),
    };
    let frame = response.encode_to_vec();
    assert!(matches!(decode_list_credential_summaries_response(&frame),
        Err(error) if error.reason == ProtoErrorReason::MessageTooLarge));
}

#[test]
fn client_buffer_bound_covers_a_full_page_and_rejects_oversized_frames() -> ProtoResult<()> {
    let mut page = pb::CredentialInventoryPage::default()
        .with_next_cursor(vec![1; MAX_CREDENTIAL_INVENTORY_CURSOR_BYTES]);
    let suffix = "x".repeat(253);
    for index in 0..MAX_CREDENTIAL_INVENTORY_PAGE_SIZE {
        page.summaries.push(
            pb::CredentialInventorySummary::default()
                .with_credential_id(format!("{index:03}{suffix}"))
                .with_format(credential_format_to_proto(CredentialFormat::Mdoc))
                .with_status(pb::CredentialLifecycleStatus::Active)
                .with_received_at(pb::UnixTimestamp {
                    seconds: MAX_SAFE_UNIX_TIMESTAMP_SECONDS - 1,
                })
                .with_issuer_valid_until(pb::UnixTimestamp {
                    seconds: MAX_SAFE_UNIX_TIMESTAMP_SECONDS,
                }),
        );
    }
    let response = pb::ListCredentialSummariesResponse {
        outcome: Some(page.into()),
    };
    let wire = encode_list_credential_summaries_response(&response)?;
    assert!(wire.len() <= MAX_CREDENTIAL_INVENTORY_LIST_RESPONSE_BYTES);
    assert_eq!(decode_list_credential_summaries_response(&wire)?, response);

    let oversized_len = MAX_CREDENTIAL_INVENTORY_LIST_RESPONSE_BYTES
        .checked_add(1)
        .ok_or_else(|| {
            reallyme_wallet_proto_codec::ProtoError::new(ProtoErrorReason::MessageTooLarge)
        })?;
    assert!(
        matches!(decode_list_credential_summaries_response(&vec![0; oversized_len]),
        Err(error) if error.reason == ProtoErrorReason::MessageTooLarge)
    );
    Ok(())
}

#[test]
fn cursor_payload_round_trips_at_its_bound_and_rejects_invalid_coordinates() -> ProtoResult<()> {
    let valid = pb::CredentialInventoryCursorPayload {
        issued_at: Some(0),
        expires_at: Some(1),
        generation: u64::MAX,
        after_credential_id: "x".repeat(256).into(),
    };
    let bytes = encode_inventory_cursor_payload(&valid)?;
    assert_eq!(bytes.len(), 286);
    assert_eq!(decode_inventory_cursor_payload(&bytes)?, valid);

    let mut missing_time = valid.clone();
    missing_time.issued_at = None;
    let mut invalid_time = valid.clone();
    invalid_time.issued_at = Some(-1);
    let mut inverted_window = valid.clone();
    inverted_window.issued_at = inverted_window.expires_at;
    let mut missing_generation = valid.clone();
    missing_generation.generation = 0;
    let mut invalid_position = valid;
    invalid_position.after_credential_id = "".into();
    for invalid in [
        missing_time,
        invalid_time,
        inverted_window,
        missing_generation,
        invalid_position,
    ] {
        assert!(matches!(
            decode_inventory_cursor_payload(&invalid.encode_to_vec()),
            Err(error) if error.reason == ProtoErrorReason::InvalidDto
        ));
    }
    Ok(())
}
