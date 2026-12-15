// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded framing for activity pages, provider records, and opaque cursors.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_types::{HistoryCursor, TransactionHistoryRecord};
use zeroize::Zeroizing;

use super::{
    codec::{fixed, invalid, require},
    history::{history_from_proto, history_to_proto},
};
use crate::{
    convert::unix_timestamp_from_proto, decode::decode_message_with_limit,
    encode::encode_message_with_limit, ProtoResult, MAX_WALLET_PROTO_MESSAGE_BYTES,
};

/// Limits worst-case pages of history metadata to the public Wallet byte budget.
pub const MAX_WALLET_ACTIVITY_PAGE_SIZE: u32 = 16;
const MAX_CURSOR_PAYLOAD_BYTES: usize = 192;
const MAX_CURSOR_SCOPE_BYTES: usize = 112;
const CURSOR_NONCE_BYTES: usize = 12;
const CURSOR_TAG_BYTES: usize = 16;
const MAX_CURSOR_BYTES: usize = MAX_CURSOR_PAYLOAD_BYTES + CURSOR_NONCE_BYTES + CURSOR_TAG_BYTES;
const SHA256_BYTES: usize = 32;
const MAX_REQUEST_BYTES: usize = 256;

/// Encode a bounded, validated activity request.
pub fn encode_read_wallet_activity_request(
    request: &pb::ReadWalletActivityRequest,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_read_wallet_activity_request(request)?;
    encode_message_with_limit(request, MAX_REQUEST_BYTES)
}

/// Decode an activity query before spending any provider turns.
pub fn decode_read_wallet_activity_request(
    bytes: &[u8],
) -> ProtoResult<pb::ReadWalletActivityRequest> {
    let request = decode_message_with_limit(bytes, MAX_REQUEST_BYTES)?;
    validate_read_wallet_activity_request(&request)?;
    Ok(request)
}

/// Check the bounds and view of an already constructed activity DTO.
pub fn validate_read_wallet_activity_request(
    request: &pb::ReadWalletActivityRequest,
) -> ProtoResult<()> {
    validate_view(request.view)?;
    validate_limit(request.page_size)?;
    require(request.cursor.len() <= MAX_CURSOR_BYTES)
}

fn validate_limit(limit: u32) -> ProtoResult<()> {
    require((1..=MAX_WALLET_ACTIVITY_PAGE_SIZE).contains(&limit))
}

fn validate_view(
    view: buffa::EnumValue<pb::WalletActivityView>,
) -> ProtoResult<pb::WalletActivityView> {
    view.as_known()
        .filter(|view| *view != pb::WalletActivityView::Unspecified)
        .ok_or_else(invalid)
}

/// Decode bounded, shape-validated records for complete chain verification.
pub fn decode_wallet_activity_records(
    records: &[pb::TransactionHistoryRecord],
) -> ProtoResult<Vec<TransactionHistoryRecord>> {
    require(u32::try_from(records.len()).is_ok_and(|len| len <= MAX_WALLET_ACTIVITY_PAGE_SIZE))?;
    records.iter().map(history_from_proto).collect()
}

/// Build the generated history metadata from an already verified record.
pub fn encode_wallet_activity_record(
    record: &TransactionHistoryRecord,
) -> ProtoResult<pb::TransactionHistoryRecord> {
    history_to_proto(record)
}

/// Validate the positions and derive the contiguous chain verifier inputs.
/// Structure alone does not authenticate a history head.
pub fn wallet_activity_history_cursor(
    snapshot: &pb::WalletActivitySnapshot,
    after: &pb::WalletActivityPosition,
    limit: u32,
) -> ProtoResult<HistoryCursor> {
    validate_limit(limit)?;
    let (origin, origin_hash) = position(snapshot.origin.as_option().ok_or_else(invalid)?)?;
    let (through_sequence, through_hash) =
        position(snapshot.head.as_option().ok_or_else(invalid)?)?;
    let (after_sequence, after_hash) = position(after)?;
    require(origin <= after_sequence && after_sequence <= through_sequence)?;
    require(after_sequence != origin || after_hash == origin_hash)?;
    require(after_sequence != through_sequence || after_hash == through_hash)?;
    Ok(HistoryCursor {
        after_sequence,
        after_hash,
        through_sequence,
        through_hash,
        limit,
    })
}

fn position(position: &pb::WalletActivityPosition) -> ProtoResult<(u64, [u8; SHA256_BYTES])> {
    let hash = fixed(&position.entry_hash)?;
    require((position.sequence == 0) == (hash == [0; SHA256_BYTES]))?;
    Ok((position.sequence, hash))
}

/// Produce the private canonical payload before sealing a continuation.
pub fn encode_wallet_activity_cursor_payload(
    payload: &pb::WalletActivityCursorPayload,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_cursor_payload(payload)?;
    encode_message_with_limit(payload, MAX_CURSOR_PAYLOAD_BYTES)
}

/// Decode a continuation payload only after authenticated decryption.
pub fn decode_wallet_activity_cursor_payload(
    bytes: &[u8],
) -> ProtoResult<pb::WalletActivityCursorPayload> {
    let payload = decode_message_with_limit(bytes, MAX_CURSOR_PAYLOAD_BYTES)?;
    validate_cursor_payload(&payload)?;
    Ok(payload)
}

fn validate_cursor_payload(payload: &pb::WalletActivityCursorPayload) -> ProtoResult<()> {
    let verified = wallet_activity_history_cursor(
        payload.snapshot.as_option().ok_or_else(invalid)?,
        payload.after.as_option().ok_or_else(invalid)?,
        1,
    )?;
    require(verified.after_sequence < verified.through_sequence)?;
    let issued = unix_timestamp_from_proto(payload.issued_at.as_option().ok_or_else(invalid)?)?;
    let deadline = unix_timestamp_from_proto(payload.valid_until.as_option().ok_or_else(invalid)?)?;
    require(issued < deadline)
}

/// Encode the host authorization and query bindings used as cursor AAD.
pub fn encode_wallet_activity_cursor_scope(
    scope: &pb::WalletActivityCursorScope,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_view(scope.view)?;
    validate_limit(scope.page_size)?;
    for binding in [
        &scope.wallet_instance_sha256,
        &scope.holder_key_handle_sha256,
        &scope.grant_scope,
    ] {
        require(binding.len() == SHA256_BYTES && binding.iter().any(|byte| *byte != 0))?;
    }
    encode_message_with_limit(scope, MAX_CURSOR_SCOPE_BYTES)
}

/// Encode one validated activity page or typed failure.
pub fn encode_read_wallet_activity_response(
    response: &pb::ReadWalletActivityResponse,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_response(response)?;
    encode_message_with_limit(response, MAX_WALLET_PROTO_MESSAGE_BYTES)
}

/// Decode one bounded activity page or typed failure.
pub fn decode_read_wallet_activity_response(
    bytes: &[u8],
) -> ProtoResult<pb::ReadWalletActivityResponse> {
    let response = decode_message_with_limit(bytes, MAX_WALLET_PROTO_MESSAGE_BYTES)?;
    validate_response(&response)?;
    Ok(response)
}

fn validate_response(response: &pb::ReadWalletActivityResponse) -> ProtoResult<()> {
    use pb::read_wallet_activity_response::Outcome;
    match response.outcome.as_ref().ok_or_else(invalid)? {
        Outcome::Page(page) => validate_page(page),
        Outcome::Error(reason) => require(
            reason
                .as_known()
                .is_some_and(|reason| reason != pb::WalletActivityErrorReason::Unspecified),
        ),
    }
}

fn validate_page(page: &pb::WalletActivityPage) -> ProtoResult<()> {
    let view = validate_view(page.view)?;
    let snapshot = page.snapshot.as_option().ok_or_else(invalid)?;
    let origin = snapshot.origin.as_option().ok_or_else(invalid)?;
    let cursor = wallet_activity_history_cursor(
        snapshot,
        page.verified_through.as_option().ok_or_else(invalid)?,
        MAX_WALLET_ACTIVITY_PAGE_SIZE,
    )?;
    require(
        page.next_cursor.len() <= MAX_CURSOR_BYTES
            && (cursor.after_sequence == cursor.through_sequence) == page.next_cursor.is_empty(),
    )?;
    let mut last = origin.sequence;
    for record in decode_wallet_activity_records(&page.records)? {
        require(last < record.sequence && record.sequence <= cursor.after_sequence)?;
        require(match view {
            pb::WalletActivityView::Issuance => {
                record.purpose == reallyme_wallet_types::HistoryPurpose::Issuance
            }
            pb::WalletActivityView::Presentation => {
                record.purpose == reallyme_wallet_types::HistoryPurpose::Presentation
            }
            _ => true,
        })?;
        last = record.sequence;
    }
    Ok(())
}
