// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded protobuf framing for Wallet rights receipts and holder queries.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_types::{NonEmptyIdentifier, UnixTimestamp};
use zeroize::Zeroizing;

use crate::decode::decode_message_with_limits;
use crate::encode::encode_message_with_limit;
use crate::{ProtoError, ProtoErrorReason, ProtoResult};
use pb::{
    wallet_rights_request::Operation, wallet_rights_response::Outcome,
    WalletRightsReceiptState as State, WalletRightsRequestKind as Kind,
};

/// Maximum entries retained without evicting replay evidence.
pub const MAX_REQUESTS: usize = 128;
/// Width of a request commitment or authenticated scope.
pub const DIGEST_BYTES: usize = 32;
const PAGE_SIZE: u32 = 32;
const REQUEST_BYTES: usize = 128;
const RESPONSE_BYTES: usize = 4096;
const RECEIPT_BYTES: usize = 512;
const JOURNAL_BYTES: usize = 65_536;
const ELEMENT_MEMORY: usize = 131_072;

const fn invalid() -> ProtoError {
    ProtoError::new(ProtoErrorReason::InvalidDto)
}

fn digest(bytes: &[u8]) -> ProtoResult<()> {
    if bytes.len() != DIGEST_BYTES || bytes.iter().all(|byte| *byte == 0) {
        return Err(invalid());
    }
    Ok(())
}

fn validate_request(request: &pb::WalletRightsRequest) -> ProtoResult<()> {
    match request.operation.as_ref().ok_or_else(invalid)? {
        Operation::ListRequests(list)
            if (1..=PAGE_SIZE).contains(&list.page_size)
                && usize::try_from(list.after_count).is_ok_and(|count| count <= MAX_REQUESTS) =>
        {
            Ok(())
        }
        Operation::GetRequestStatus(get) => digest(&get.request_sha256),
        _ => Err(invalid()),
    }
}

fn fields(kind: Option<Kind>, state: Option<State>, revision: u64, at: i64) -> ProtoResult<()> {
    if !matches!(kind, Some(Kind::DataErasure | Kind::RelyingPartyReport))
        || !matches!(
            (revision, state),
            (1, Some(State::Recorded)) | (2, Some(State::Withdrawn))
        )
        || at <= 0
        || UnixTimestamp::from_seconds(at).is_err()
    {
        return Err(invalid());
    }
    Ok(())
}

fn validate_status(status: &pb::WalletRightsRequestStatus) -> ProtoResult<()> {
    digest(&status.request_sha256)?;
    fields(
        status.kind.as_known(),
        status.state.as_known(),
        status.revision,
        status.recorded_at_unix,
    )
}

fn validate_response(response: &pb::WalletRightsResponse) -> ProtoResult<()> {
    match response.outcome.as_ref().ok_or_else(invalid)? {
        Outcome::Status(status) => validate_status(status),
        Outcome::Page(page) => {
            let count = u32::try_from(page.requests.len()).map_err(|_| invalid())?;
            if count > PAGE_SIZE
                || page.next_after_count.is_some_and(|next| {
                    count == 0
                        || next < count
                        || !usize::try_from(next).is_ok_and(|n| n < MAX_REQUESTS)
                })
            {
                return Err(invalid());
            }
            for (index, item) in page.requests.iter().enumerate() {
                validate_status(item)?;
                if page
                    .requests
                    .iter()
                    .take(index)
                    .any(|prior| prior.request_sha256 == item.request_sha256)
                {
                    return Err(invalid());
                }
            }
            Ok(())
        }
        Outcome::Error(reason)
            if !matches!(
                reason.as_known(),
                None | Some(pb::WalletRightsErrorReason::Unspecified)
            ) =>
        {
            Ok(())
        }
        _ => Err(invalid()),
    }
}

fn validate_receipt(receipt: &pb::WalletRightsReceipt) -> ProtoResult<()> {
    let binding = receipt.binding.as_option().ok_or_else(invalid)?;
    NonEmptyIdentifier::try_from(binding.wallet_instance_id.as_str()).map_err(|_| invalid())?;
    digest(&binding.request_sha256)?;
    digest(&binding.holder_scope_sha256)?;
    digest(&binding.source_id_sha256)?;
    fields(
        binding.kind.as_known(),
        receipt.state.as_known(),
        receipt.revision,
        receipt.recorded_at_unix,
    )
}

fn validate_journal(journal: &pb::WalletRightsJournal) -> ProtoResult<()> {
    NonEmptyIdentifier::try_from(journal.wallet_instance_id.as_str()).map_err(|_| invalid())?;
    digest(&journal.holder_scope_sha256)?;
    if journal.receipts.is_empty() || journal.receipts.len() > MAX_REQUESTS {
        return Err(invalid());
    }
    for (index, receipt) in journal.receipts.iter().enumerate() {
        validate_receipt(receipt)?;
        let binding = receipt.binding.as_option().ok_or_else(invalid)?;
        if binding.wallet_instance_id != journal.wallet_instance_id
            || binding.holder_scope_sha256 != journal.holder_scope_sha256
            || journal
                .receipts
                .iter()
                .take(index)
                .any(|prior| prior.binding.request_sha256 == binding.request_sha256)
        {
            return Err(invalid());
        }
    }
    Ok(())
}

/// Canonical generated bytes authenticated by the configured source.
pub fn encode_receipt(receipt: &pb::WalletRightsReceipt) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_receipt(receipt)?;
    encode_message_with_limit(receipt, RECEIPT_BYTES)
}

/// Validate and bound the encoded rights request.
pub fn encode_request(value: &pb::WalletRightsRequest) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_request(value)?;
    encode_message_with_limit(value, REQUEST_BYTES)
}

/// Reject ambiguous or noncanonical request encodings before use.
pub fn decode_request(wire: &[u8]) -> ProtoResult<pb::WalletRightsRequest> {
    let value = decode_message_with_limits(wire, REQUEST_BYTES, ELEMENT_MEMORY)?;
    if encode_request(&value)?.as_slice() != wire {
        return Err(invalid());
    }
    Ok(value)
}

/// Validate and bound the encoded rights response.
pub fn encode_response(value: &pb::WalletRightsResponse) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_response(value)?;
    encode_message_with_limit(value, RESPONSE_BYTES)
}

/// Reject ambiguous or noncanonical response encodings before use.
pub fn decode_response(wire: &[u8]) -> ProtoResult<pb::WalletRightsResponse> {
    let value = decode_message_with_limits(wire, RESPONSE_BYTES, ELEMENT_MEMORY)?;
    if encode_response(&value)?.as_slice() != wire {
        return Err(invalid());
    }
    Ok(value)
}

/// Validate and bound the encoded rights journal.
pub fn encode_journal(value: &pb::WalletRightsJournal) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_journal(value)?;
    encode_message_with_limit(value, JOURNAL_BYTES)
}

/// Reject ambiguous or noncanonical journal encodings before use.
pub fn decode_journal(wire: &[u8]) -> ProtoResult<pb::WalletRightsJournal> {
    let value = decode_message_with_limits(wire, JOURNAL_BYTES, ELEMENT_MEMORY)?;
    if encode_journal(&value)?.as_slice() != wire {
        return Err(invalid());
    }
    Ok(value)
}
