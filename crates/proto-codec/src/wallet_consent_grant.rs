// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded framing for current consent grants and their protected records.

use std::collections::BTreeSet;

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_types::{NonEmptyIdentifier, UnixTimestamp, MAX_CONSENT_SCOPE_ATTRIBUTES};
use zeroize::Zeroizing;

use crate::decode::decode_message_with_limit;
use crate::encode::encode_message_with_limit;
use crate::{ProtoError, ProtoErrorReason, ProtoResult, MAX_WALLET_PROTO_MESSAGE_BYTES};

/// Maximum size of a page of current consent grants.
pub const MAX_CONSENT_GRANT_PAGE_SIZE: u32 = 64;
/// Maximum size of an opaque protected consent cursor.
pub const MAX_CONSENT_GRANT_CURSOR_BYTES: usize = 512;
const BINDING_BYTES: usize = 32;
const MAX_TERMS_BYTES: usize = 16 * 1_024;
const MAX_GRANT_MESSAGE_BYTES: usize = 24 * 1_024;
const MAX_APPROVAL_BYTES: usize = 4_096;
const MAX_LIST_REQUEST_BYTES: usize = 1_024;

/// Encode the exact grant terms for holder approval and durable storage.
pub fn encode_wallet_consent_grant_terms(
    terms: &pb::WalletConsentGrantTerms,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_terms(terms)?;
    encode_message_with_limit(terms, MAX_TERMS_BYTES)
}

/// Admit a create request before obtaining holder authority.
pub fn decode_create_wallet_consent_grant_request(
    wire: &[u8],
) -> ProtoResult<pb::CreateWalletConsentGrantRequest> {
    let request = decode_message_with_limit(wire, MAX_GRANT_MESSAGE_BYTES)?;
    validate_create(&request)?;
    Ok(request)
}

/// Encode a typed create request under the same limits used for admission.
pub fn encode_create_wallet_consent_grant_request(
    request: &pb::CreateWalletConsentGrantRequest,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_create(request)?;
    encode_message_with_limit(request, MAX_GRANT_MESSAGE_BYTES)
}

/// Decode a scoped list request. Cursor authentication belongs to the store.
pub fn decode_list_wallet_consent_grants_request(
    wire: &[u8],
) -> ProtoResult<pb::ListWalletConsentGrantsRequest> {
    let request = decode_message_with_limit(wire, MAX_LIST_REQUEST_BYTES)?;
    validate_list(&request)?;
    Ok(request)
}

/// Encode a typed list request and its bounded opaque cursor.
pub fn encode_list_wallet_consent_grants_request(
    request: &pb::ListWalletConsentGrantsRequest,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_list(request)?;
    encode_message_with_limit(request, MAX_LIST_REQUEST_BYTES)
}

/// Decode the exact grant identity, expected revision, and withdrawal key.
pub fn decode_withdraw_wallet_consent_grant_request(
    wire: &[u8],
) -> ProtoResult<pb::WithdrawWalletConsentGrantRequest> {
    let request = decode_message_with_limit(wire, MAX_LIST_REQUEST_BYTES)?;
    validate_withdraw(&request)?;
    Ok(request)
}

/// Encode a typed, retryable withdrawal request.
pub fn encode_withdraw_wallet_consent_grant_request(
    request: &pb::WithdrawWalletConsentGrantRequest,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_withdraw(request)?;
    encode_message_with_limit(request, MAX_LIST_REQUEST_BYTES)
}

/// Decode and validate a generated mutation outcome.
pub fn decode_wallet_consent_grant_mutation_response(
    wire: &[u8],
) -> ProtoResult<pb::WalletConsentGrantMutationResponse> {
    let response = decode_message_with_limit(wire, MAX_GRANT_MESSAGE_BYTES)?;
    validate_mutation_response(&response)?;
    Ok(response)
}

/// Encode a complete mutation outcome for the SDK.
pub fn encode_wallet_consent_grant_mutation_response(
    response: &pb::WalletConsentGrantMutationResponse,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_mutation_response(response)?;
    encode_message_with_limit(response, MAX_GRANT_MESSAGE_BYTES)
}

/// Decode a current-grant page or a typed list failure.
pub fn decode_list_wallet_consent_grants_response(
    wire: &[u8],
) -> ProtoResult<pb::ListWalletConsentGrantsResponse> {
    let response = decode_message_with_limit(wire, MAX_WALLET_PROTO_MESSAGE_BYTES)?;
    validate_list_response(&response)?;
    Ok(response)
}

/// Encode a bounded, consistently ordered page or typed list failure.
pub fn encode_list_wallet_consent_grants_response(
    response: &pb::ListWalletConsentGrantsResponse,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_list_response(response)?;
    encode_message_with_limit(response, MAX_WALLET_PROTO_MESSAGE_BYTES)
}

/// Decode a protected grant record before using its current state.
pub fn decode_wallet_consent_grant_record(
    wire: &[u8],
) -> ProtoResult<pb::WalletConsentGrantRecord> {
    let record = decode_message_with_limit(wire, MAX_GRANT_MESSAGE_BYTES)?;
    validate_wallet_consent_grant_record(&record)?;
    Ok(record)
}

/// Encode a validated current record independently of receipt storage.
pub fn encode_wallet_consent_grant_record(
    record: &pb::WalletConsentGrantRecord,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_wallet_consent_grant_record(record)?;
    encode_message_with_limit(record, MAX_GRANT_MESSAGE_BYTES)
}

/// Validate stored shape. Wallet and holder scope still require authentication.
pub fn validate_wallet_consent_grant_record(
    record: &pb::WalletConsentGrantRecord,
) -> ProtoResult<()> {
    identifier(record.wallet_instance_id.as_str())?;
    binding(&record.holder_scope_sha256)?;
    validate_state(
        &record.grant_id,
        record.terms.as_option(),
        record.revision,
        record.granted_at_unix,
        record.withdrawn_at_unix,
    )?;
    if record.withdrawn_at_unix.is_some() {
        binding(&record.withdrawal_idempotency_key)?;
    } else if !record.withdrawal_idempotency_key.is_empty() {
        return Err(invalid());
    }
    Ok(())
}

fn validate_create(request: &pb::CreateWalletConsentGrantRequest) -> ProtoResult<()> {
    binding(&request.grant_id)?;
    if request.holder_approval.is_empty() || request.holder_approval.len() > MAX_APPROVAL_BYTES {
        return Err(invalid());
    }
    validate_terms_size(request.terms.as_option().ok_or_else(invalid)?)
}

fn validate_list(request: &pb::ListWalletConsentGrantsRequest) -> ProtoResult<()> {
    if !(1..=MAX_CONSENT_GRANT_PAGE_SIZE).contains(&request.page_size)
        || request.cursor.len() > MAX_CONSENT_GRANT_CURSOR_BYTES
    {
        return Err(invalid());
    }
    Ok(())
}

fn validate_withdraw(request: &pb::WithdrawWalletConsentGrantRequest) -> ProtoResult<()> {
    binding(&request.grant_id)?;
    binding(&request.idempotency_key)?;
    if request.expected_revision == 0 {
        return Err(invalid());
    }
    Ok(())
}

fn validate_mutation_response(
    response: &pb::WalletConsentGrantMutationResponse,
) -> ProtoResult<()> {
    use pb::wallet_consent_grant_mutation_response::Outcome;
    match response.outcome.as_ref().ok_or_else(invalid)? {
        Outcome::Grant(grant) => validate_summary(grant),
        Outcome::Error(reason) => validate_reason(reason.as_known()),
    }
}

fn validate_list_response(response: &pb::ListWalletConsentGrantsResponse) -> ProtoResult<()> {
    use pb::list_wallet_consent_grants_response::Outcome;
    let page = match response.outcome.as_ref().ok_or_else(invalid)? {
        Outcome::Page(page) => page,
        Outcome::Error(reason) => return validate_reason(reason.as_known()),
    };
    if u32::try_from(page.grants.len()).map_err(|_| invalid())? > MAX_CONSENT_GRANT_PAGE_SIZE
        || page.next_cursor.len() > MAX_CONSENT_GRANT_CURSOR_BYTES
        || (page.grants.is_empty() && !page.next_cursor.is_empty())
        || page.grants.windows(2).any(|pair| match pair {
            [before, after] => before.grant_id.as_slice() >= after.grant_id.as_slice(),
            _ => true,
        })
    {
        return Err(invalid());
    }
    for summary in &page.grants {
        validate_summary(summary)?;
    }
    Ok(())
}

fn validate_summary(summary: &pb::WalletConsentGrantSummary) -> ProtoResult<()> {
    validate_state(
        &summary.grant_id,
        summary.terms.as_option(),
        summary.revision,
        summary.granted_at_unix,
        summary.withdrawn_at_unix,
    )?;
    match (summary.state.as_known(), summary.withdrawn_at_unix) {
        (
            Some(pb::WalletConsentGrantState::Active | pb::WalletConsentGrantState::Expired),
            None,
        )
        | (Some(pb::WalletConsentGrantState::Withdrawn), Some(_)) => Ok(()),
        _ => Err(invalid()),
    }
}

fn validate_state(
    grant_id: &[u8],
    terms: Option<&pb::WalletConsentGrantTerms>,
    revision: u64,
    granted_at: i64,
    withdrawn_at: Option<i64>,
) -> ProtoResult<()> {
    let terms = terms.ok_or_else(invalid)?;
    binding(grant_id)?;
    validate_terms_size(terms)?;
    time(granted_at)?;
    if granted_at >= terms.valid_until_unix
        || terms
            .retention_until_unix
            .is_some_and(|until| until <= granted_at)
        || revision == 0
    {
        return Err(invalid());
    }
    if let Some(withdrawn) = withdrawn_at {
        time(withdrawn)?;
        if revision < 2 || withdrawn < granted_at {
            return Err(invalid());
        }
    }
    Ok(())
}

fn validate_terms_size(terms: &pb::WalletConsentGrantTerms) -> ProtoResult<()> {
    use buffa::Message;

    validate_terms(terms)?;
    if usize::try_from(terms.encoded_len()).map_err(|_| invalid())? > MAX_TERMS_BYTES {
        return Err(invalid());
    }
    Ok(())
}

fn validate_terms(terms: &pb::WalletConsentGrantTerms) -> ProtoResult<()> {
    identifier(terms.purpose_id.as_str())?;
    identifier(terms.relying_party_id.as_str())?;
    identifiers(terms.claims.iter().map(|name| name.as_str()))?;
    identifiers(terms.credential_type_ids.iter().map(|name| name.as_str()))?;
    binding(&terms.transaction_sha256)?;
    time(terms.valid_until_unix)?;
    match (terms.retention_kind.as_known(), terms.retention_until_unix) {
        (Some(pb::ConsentRetentionKind::NoRetention), None) => Ok(()),
        (Some(pb::ConsentRetentionKind::Until), Some(until)) => time(until),
        _ => Err(invalid()),
    }
}

fn identifiers<'a>(values: impl ExactSizeIterator<Item = &'a str>) -> ProtoResult<()> {
    if !(1..=MAX_CONSENT_SCOPE_ATTRIBUTES).contains(&values.len()) {
        return Err(invalid());
    }
    let mut seen = BTreeSet::new();
    for value in values {
        identifier(value)?;
        if !seen.insert(value) {
            return Err(invalid());
        }
    }
    Ok(())
}

fn identifier(value: &str) -> ProtoResult<()> {
    NonEmptyIdentifier::try_from(value)
        .map(|_| ())
        .map_err(|_| invalid())
}

fn binding(value: &[u8]) -> ProtoResult<()> {
    if value.len() != BINDING_BYTES || value.iter().all(|byte| *byte == 0) {
        return Err(invalid());
    }
    Ok(())
}

fn time(value: i64) -> ProtoResult<()> {
    UnixTimestamp::from_seconds(value).map_err(|_| invalid())?;
    if value == 0 {
        return Err(invalid());
    }
    Ok(())
}

fn validate_reason(reason: Option<pb::WalletConsentGrantErrorReason>) -> ProtoResult<()> {
    match reason {
        None | Some(pb::WalletConsentGrantErrorReason::Unspecified) => Err(invalid()),
        Some(_) => Ok(()),
    }
}

const fn invalid() -> ProtoError {
    ProtoError::new(ProtoErrorReason::InvalidDto)
}
