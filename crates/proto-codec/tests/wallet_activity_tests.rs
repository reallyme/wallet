// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wire fixtures for bounded Wallet activity requests and exports.

use buffa::{EnumValue, Message};
use reallyme_wallet_proto::{generated::proto::reallyme::wallet::v1 as pb, SecretString};
use reallyme_wallet_proto_codec::{
    policy_records::activity::{
        decode_read_wallet_activity_request, decode_read_wallet_activity_response,
        encode_read_wallet_activity_request, encode_read_wallet_activity_response,
        MAX_WALLET_ACTIVITY_PAGE_SIZE,
    },
    ProtoErrorReason, ProtoResult, MAX_WALLET_PROTO_MESSAGE_BYTES,
};
use reallyme_wallet_types::{MAX_HISTORY_ATTRIBUTES, MAX_HISTORY_CREDENTIALS};

#[test]
fn activity_request_has_stable_wire_and_rejects_unbounded_or_unspecified_queries() -> ProtoResult<()>
{
    let original = pb::ReadWalletActivityRequest::default()
        .with_view(pb::WalletActivityView::Export)
        .with_page_size(MAX_WALLET_ACTIVITY_PAGE_SIZE);
    let wire = encode_read_wallet_activity_request(&original)?;
    assert_eq!(wire.as_slice(), &[0x08, 0x04, 0x10, 0x10]);
    assert_eq!(decode_read_wallet_activity_request(&wire)?, original);

    for invalid in [
        original
            .clone()
            .with_view(pb::WalletActivityView::Unspecified),
        original.clone().with_view(EnumValue::Unknown(i32::MAX)),
        original.clone().with_page_size(0_u32),
        original
            .clone()
            .with_page_size(MAX_WALLET_ACTIVITY_PAGE_SIZE + 1),
        original.with_cursor(vec![1; 221]),
    ] {
        assert!(
            matches!(encode_read_wallet_activity_request(&invalid), Err(error)
            if error.reason == ProtoErrorReason::InvalidDto)
        );
        assert!(
            matches!(decode_read_wallet_activity_request(&invalid.encode_to_vec()), Err(error)
            if error.reason == ProtoErrorReason::InvalidDto)
        );
    }
    Ok(())
}

#[test]
fn activity_maximum_shape_export_round_trips_inside_the_response_budget() -> ProtoResult<()> {
    let origin = pb::WalletActivityPosition::default().with_entry_hash(vec![0; 32]);
    let head = pb::WalletActivityPosition::default()
        .with_sequence(u64::from(MAX_WALLET_ACTIVITY_PAGE_SIZE))
        .with_entry_hash(vec![1; 32]);
    let mut page = pb::WalletActivityPage::default()
        .with_view(pb::WalletActivityView::Export)
        .with_snapshot(
            pb::WalletActivitySnapshot::default()
                .with_origin(origin)
                .with_head(head.clone()),
        )
        .with_verified_through(head);
    let names = (0..MAX_HISTORY_ATTRIBUTES)
        .map(|index| format!("{index:03}{}", "a".repeat(253)).into())
        .collect::<Vec<SecretString>>();
    let ids = (0..MAX_HISTORY_CREDENTIALS)
        .map(|index| format!("{index:03}{}", "b".repeat(253)).into())
        .collect::<Vec<SecretString>>();
    for sequence in 1..=u64::from(MAX_WALLET_ACTIVITY_PAGE_SIZE) {
        page.records.push(
            pb::TransactionHistoryRecord::default()
                .with_schema_version(2_u32)
                .with_id("fixture-record")
                .with_purpose(pb::HistoryPurpose::HISTORY_PURPOSE_PRESENTATION)
                .with_outcome(pb::HistoryOutcome::HISTORY_OUTCOME_COMPLETED)
                .with_reason(pb::HistoryFailureReason::HISTORY_FAILURE_REASON_NONE)
                .with_relying_party_id("fixture-relying-party")
                .with_requested(names.clone())
                .with_presented(names.clone())
                .with_credential_ids(ids.clone())
                .with_consent_digest(vec![1; 32])
                .with_operation_id("fixture-operation")
                .with_occurred_at(1_i64)
                .with_sequence(sequence)
                .with_previous_hash(vec![if sequence == 1 { 0 } else { 1 }; 32])
                .with_entry_hash(vec![1; 32]),
        );
    }
    let response = pb::ReadWalletActivityResponse {
        outcome: Some(page.into()),
    };
    let wire = encode_read_wallet_activity_response(&response)?;
    assert!(wire.len() <= MAX_WALLET_PROTO_MESSAGE_BYTES);
    assert_eq!(decode_read_wallet_activity_response(&wire)?, response);
    Ok(())
}
