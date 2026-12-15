// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded framing for Wallet's standalone credential inventory query.

use core::num::NonZeroU16;
use openid4vci_proto::generated::proto::reallyme::openid4vci::v1::CredentialFormat as WireFormat;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_types::{
    CredentialFormat, CredentialInventoryExpiryWindow, CredentialRecordId, CredentialStatus,
    UnixTimestamp,
};
use zeroize::Zeroizing;

use crate::convert::{
    credential_format_from_proto, credential_status_from_proto, unix_timestamp_from_proto,
    unix_timestamp_to_proto,
};
use crate::{ProtoError, ProtoErrorReason, ProtoResult};

/// Maximum count of summaries returned by one query.
pub const MAX_CREDENTIAL_INVENTORY_PAGE_SIZE: u16 = 64;
/// Maximum wire size of the opaque pagination cursor.
pub const MAX_CREDENTIAL_INVENTORY_CURSOR_BYTES: usize =
    MAX_CURSOR_PAYLOAD_BYTES + CURSOR_AEAD_OVERHEAD_BYTES;
// Three fixed-width fields and one bounded 256-byte credential identifier.
const MAX_CURSOR_PAYLOAD_BYTES: usize = 286;
// AES-256-GCM-SIV stores a 12-byte nonce and a 16-byte authentication tag.
const CURSOR_AEAD_OVERHEAD_BYTES: usize = 28;
// Three 32-byte bindings, page and format/status selectors, and two timestamps.
const MAX_CURSOR_SCOPE_BYTES: usize = 144;
const MAX_REQUEST_BYTES: usize = 384;
/// Maximum encoded size of a standalone inventory page or typed client error.
pub const MAX_CREDENTIAL_INVENTORY_LIST_RESPONSE_BYTES: usize = 20_480;
// The wire cap alone would allow thousands of empty embedded summaries.
const MAX_RESPONSE_ELEMENT_MEMORY_BYTES: usize = 16_384;

/// Maximum provider response bytes accepted by the inventory-list executor.
pub const MAX_INVENTORY_LIST_PROVIDER_RESPONSE_BYTES: usize = 40_960;
const MAX_INVENTORY_PROVIDER_ELEMENT_MEMORY_BYTES: usize = 32_768;

/// Decode a provider response using the inventory executor's smaller budgets.
pub fn decode_inventory_list_provider_response(
    bytes: &[u8],
) -> ProtoResult<pb::WalletProviderResponse> {
    crate::decode::decode_message_with_limits(
        bytes,
        MAX_INVENTORY_LIST_PROVIDER_RESPONSE_BYTES,
        MAX_INVENTORY_PROVIDER_ELEMENT_MEMORY_BYTES,
    )
}

/// Return validated page size and exact optional format for a typed request.
pub fn credential_inventory_query(
    request: &pb::ListCredentialSummariesRequest,
) -> ProtoResult<(NonZeroU16, Option<CredentialFormat>)> {
    if request.cursor.len() > MAX_CREDENTIAL_INVENTORY_CURSOR_BYTES {
        return Err(invalid());
    }
    validate_local_status(request.local_status)?;
    request
        .expiry_window
        .as_option()
        .map(credential_inventory_expiry_window_from_proto)
        .transpose()?;
    validate_query(request.page_size, request.format)
}

/// Validate both bounds of the generated inventory expiry selector.
pub fn credential_inventory_expiry_window_from_proto(
    window: &pb::CredentialInventoryExpiryWindow,
) -> ProtoResult<CredentialInventoryExpiryWindow> {
    let from = unix_timestamp_from_proto(window.from_inclusive.as_option().ok_or_else(invalid)?)
        .map_err(|_| invalid())?;
    let before =
        unix_timestamp_from_proto(window.before_exclusive.as_option().ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
    CredentialInventoryExpiryWindow::new(from, before).map_err(|_| invalid())
}

/// Encode the already validated expiry selector for the provider and cursor.
#[must_use]
pub fn credential_inventory_expiry_window_to_proto(
    window: CredentialInventoryExpiryWindow,
) -> pb::CredentialInventoryExpiryWindow {
    let (from, before) = window.bounds();
    pb::CredentialInventoryExpiryWindow {
        from_inclusive: Some(unix_timestamp_to_proto(from)).into(),
        before_exclusive: Some(unix_timestamp_to_proto(before)).into(),
    }
}

fn validate_local_status(
    status: Option<buffa::EnumValue<pb::CredentialLifecycleStatus>>,
) -> ProtoResult<()> {
    if status.is_some_and(|value| value.as_known() != Some(pb::CredentialLifecycleStatus::Revoked))
    {
        return Err(invalid());
    }
    Ok(())
}

fn validate_query(
    page_size: u32,
    format: Option<buffa::EnumValue<WireFormat>>,
) -> ProtoResult<(NonZeroU16, Option<CredentialFormat>)> {
    let limit = u16::try_from(page_size)
        .ok()
        .filter(|size| *size <= MAX_CREDENTIAL_INVENTORY_PAGE_SIZE)
        .and_then(NonZeroU16::new)
        .ok_or_else(invalid)?;
    let format = format
        .map(|value| {
            credential_format_from_proto(value.as_known().ok_or_else(invalid)?)
                .map_err(|_| invalid())
        })
        .transpose()?;
    Ok((limit, format))
}

/// Decode and validate one request before any authority or inventory lookup.
pub fn decode_list_credential_summaries_request(
    bytes: &[u8],
) -> ProtoResult<pb::ListCredentialSummariesRequest> {
    let request = crate::decode::decode_message_with_limit(bytes, MAX_REQUEST_BYTES)?;
    credential_inventory_query(&request)?;
    Ok(request)
}

/// Encode a validated request using the standalone v1 contract.
pub fn encode_list_credential_summaries_request(
    request: &pb::ListCredentialSummariesRequest,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    credential_inventory_query(request)?;
    crate::encode::encode_message_with_limit(request, MAX_REQUEST_BYTES)
}

/// Decode a page or typed failure without exposing a full credential record.
pub fn decode_list_credential_summaries_response(
    bytes: &[u8],
) -> ProtoResult<pb::ListCredentialSummariesResponse> {
    let response = crate::decode::decode_message_with_limits(
        bytes,
        MAX_CREDENTIAL_INVENTORY_LIST_RESPONSE_BYTES,
        MAX_RESPONSE_ELEMENT_MEMORY_BYTES,
    )?;
    validate_response(&response)?;
    Ok(response)
}

/// Encode one validated inventory outcome under the page-specific size bound.
pub fn encode_list_credential_summaries_response(
    response: &pb::ListCredentialSummariesResponse,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_response(response)?;
    crate::encode::encode_message_with_limit(response, MAX_CREDENTIAL_INVENTORY_LIST_RESPONSE_BYTES)
}

/// Encode the private cursor payload before authenticated encryption.
pub fn encode_inventory_cursor_payload(
    payload: &pb::CredentialInventoryCursorPayload,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_cursor_payload(payload)?;
    crate::encode::encode_message_with_limit(payload, MAX_CURSOR_PAYLOAD_BYTES)
}

/// Decode a private cursor payload after the runtime authenticates it.
pub fn decode_inventory_cursor_payload(
    bytes: &[u8],
) -> ProtoResult<pb::CredentialInventoryCursorPayload> {
    let payload = crate::decode::decode_message_with_limit(bytes, MAX_CURSOR_PAYLOAD_BYTES)?;
    validate_cursor_payload(&payload)?;
    Ok(payload)
}

/// Encode the private scope used as authenticated data for a Wallet cursor.
pub fn encode_inventory_cursor_scope(
    scope: &pb::CredentialInventoryCursorScope,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    const DIGEST_BYTES: usize = 32;
    if scope.wallet_instance_sha256.len() != DIGEST_BYTES
        || scope.holder_key_handle_sha256.len() != DIGEST_BYTES
        || scope.grant_scope.len() != DIGEST_BYTES
    {
        return Err(invalid());
    }
    validate_query(scope.page_size, scope.format)?;
    validate_local_status(scope.local_status)?;
    scope
        .expiry_window
        .as_option()
        .map(credential_inventory_expiry_window_from_proto)
        .transpose()?;
    crate::encode::encode_message_with_limit(scope, MAX_CURSOR_SCOPE_BYTES)
}

fn validate_cursor_payload(payload: &pb::CredentialInventoryCursorPayload) -> ProtoResult<()> {
    let (Some(issued), Some(deadline)) = (payload.issued_at, payload.expires_at) else {
        return Err(invalid());
    };
    if issued >= deadline
        || payload.generation == 0
        || UnixTimestamp::from_seconds(issued).is_err()
        || UnixTimestamp::from_seconds(deadline).is_err()
    {
        return Err(invalid());
    }
    CredentialRecordId::try_from(payload.after_credential_id.as_str()).map_err(|_| invalid())?;
    Ok(())
}

fn invalid() -> ProtoError {
    ProtoError::new(ProtoErrorReason::InvalidDto)
}

fn validate_response(response: &pb::ListCredentialSummariesResponse) -> ProtoResult<()> {
    use pb::list_credential_summaries_response::Outcome;
    match response.outcome.as_ref().ok_or_else(invalid)? {
        Outcome::Page(page) => validate_page(page),
        Outcome::Error(reason) => match reason.as_known() {
            Some(pb::CredentialInventoryListErrorReason::Unspecified) | None => Err(invalid()),
            Some(_) => Ok(()),
        },
    }
}

fn validate_page(page: &pb::CredentialInventoryPage) -> ProtoResult<()> {
    if page.summaries.len() > usize::from(MAX_CREDENTIAL_INVENTORY_PAGE_SIZE)
        || page.next_cursor.len() > MAX_CREDENTIAL_INVENTORY_CURSOR_BYTES
        || (page.summaries.is_empty() && !page.next_cursor.is_empty())
    {
        return Err(invalid());
    }
    let mut previous = None;
    for summary in page.summaries.iter() {
        let id = summary.credential_id.as_str();
        CredentialRecordId::try_from(id).map_err(|_| invalid())?;
        let status = credential_status_from_proto(summary.status.as_known().ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
        if previous.is_some_and(|last| last >= id) || status == CredentialStatus::Deleted {
            return Err(invalid());
        }
        credential_format_from_proto(summary.format.as_known().ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
        let received_at =
            unix_timestamp_from_proto(summary.received_at.as_option().ok_or_else(invalid)?)
                .map_err(|_| invalid())?;
        if let Some(expiry) = summary.issuer_valid_until.as_option() {
            let expiry = unix_timestamp_from_proto(expiry).map_err(|_| invalid())?;
            if expiry <= received_at {
                return Err(invalid());
            }
        }
        previous = Some(id);
    }
    Ok(())
}
