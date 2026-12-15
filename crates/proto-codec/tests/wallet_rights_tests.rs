// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bound and authenticate generated Wallet rights messages without emitting source data.

use pb::{
    wallet_rights_request::Operation, wallet_rights_response::Outcome,
    WalletRightsReceiptState as State, WalletRightsRequestKind as Kind,
};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::{
    wallet_rights::{
        decode_journal, decode_request, decode_response, encode_journal, encode_receipt,
        encode_request, encode_response,
    },
    ProtoErrorReason, ProtoResult,
};

fn binding(id: u8) -> pb::WalletRightsRequestBinding {
    pb::WalletRightsRequestBinding::default()
        .with_wallet_instance_id("unit")
        .with_holder_scope_sha256(vec![2; 32])
        .with_source_id_sha256(vec![3; 32])
        .with_request_sha256(vec![id; 32])
        .with_kind(Kind::DataErasure)
}

fn receipt(id: u8) -> pb::WalletRightsReceipt {
    pb::WalletRightsReceipt::default()
        .with_binding(binding(id))
        .with_state(State::Recorded)
        .with_revision(1)
        .with_recorded_at_unix(100)
}

fn list(size: u32) -> pb::WalletRightsRequest {
    pb::WalletRightsRequest::default().with_operation(Operation::ListRequests(Box::new(
        pb::ListWalletRightsRequestsRequest::default().with_page_size(size),
    )))
}

#[test]
fn rights_queries_reject_ambiguous_and_oversized_wire() -> ProtoResult<()> {
    let first = encode_request(&list(32))?;
    assert_eq!(decode_request(&first)?, list(32));
    let mut duplicate = first.clone();
    duplicate.extend_from_slice(&first);
    assert_eq!(
        decode_request(&duplicate).err().map(|error| error.reason),
        Some(ProtoErrorReason::InvalidDto)
    );
    assert_eq!(
        decode_request(&[0; 129]).err().map(|error| error.reason),
        Some(ProtoErrorReason::MessageTooLarge)
    );
    for size in [0, 33, u32::MAX] {
        assert_eq!(
            encode_request(&list(size)).err().map(|error| error.reason),
            Some(ProtoErrorReason::InvalidDto)
        );
    }
    for digest in [vec![0; 32], vec![1; 31], vec![1; 33]] {
        let request = pb::WalletRightsRequest::default().with_operation(
            Operation::GetRequestStatus(Box::new(
                pb::GetWalletRightsRequestStatusRequest::default().with_request_sha256(digest),
            )),
        );
        assert_eq!(
            encode_request(&request).err().map(|error| error.reason),
            Some(ProtoErrorReason::InvalidDto)
        );
    }
    Ok(())
}

#[test]
fn rights_journal_requires_unique_requests_and_a_single_scope() -> ProtoResult<()> {
    let journal = pb::WalletRightsJournal::default()
        .with_wallet_instance_id("unit")
        .with_holder_scope_sha256(vec![2; 32])
        .with_receipts((1..=128).map(receipt).collect::<Vec<_>>());
    let wire = encode_journal(&journal)?;
    assert_eq!(decode_journal(&wire)?, journal);
    for invalid in [
        journal.clone().with_receipts(vec![receipt(1), receipt(1)]),
        journal.clone().with_holder_scope_sha256(vec![5; 32]),
        journal.clone().with_wallet_instance_id("other"),
        journal.with_receipts((1..=129).map(receipt).collect::<Vec<_>>()),
    ] {
        assert_eq!(
            encode_journal(&invalid).err().map(|error| error.reason),
            Some(ProtoErrorReason::InvalidDto)
        );
    }
    Ok(())
}

#[test]
fn rights_codecs_reject_invalid_revisions_and_unspecified_outcomes() -> ProtoResult<()> {
    for invalid in [
        receipt(0),
        receipt(1).with_recorded_at_unix(0),
        receipt(1).with_state(State::Withdrawn),
        receipt(1).with_revision(2),
        receipt(1).with_binding(binding(1).with_kind(Kind::Unspecified)),
    ] {
        assert_eq!(
            encode_receipt(&invalid).err().map(|error| error.reason),
            Some(ProtoErrorReason::InvalidDto)
        );
    }
    let response = pb::WalletRightsResponse::default()
        .with_outcome(Outcome::Error(pb::WalletRightsErrorReason::NotFound.into()));
    assert_eq!(decode_response(&encode_response(&response)?)?, response);
    assert_eq!(
        encode_response(&response.with_outcome(Outcome::Error(
            pb::WalletRightsErrorReason::Unspecified.into()
        )))
        .err()
        .map(|error| error.reason),
        Some(ProtoErrorReason::InvalidDto)
    );
    Ok(())
}
