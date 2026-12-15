// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded Wallet session transitions and protected state.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_types::{KeyHandleId, NonEmptyIdentifier};
use zeroize::Zeroizing;

use crate::convert::unix_timestamp_from_proto;
use crate::decode::decode_message_with_limit;
use crate::encode::encode_message_with_limit;
use crate::wallet_open::{MAX_WALLET_OPEN_AUTHORIZATION_BYTES, WALLET_OPEN_BINDING_BYTES};
use crate::{ProtoError, ProtoErrorReason, ProtoResult};

const MAX_TRANSITION_BYTES: usize = 4_224;
const MAX_RESPONSE_BYTES: usize = 128;
const MAX_RECORD_BYTES: usize = 1_024;

/// Encode an exact revision-bound control request under the provider budget.
pub fn encode_wallet_session_transition_request(
    request: &pb::WalletSessionTransitionRequest,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_wallet_session_transition_request(request)?;
    encode_message_with_limit(request, MAX_TRANSITION_BYTES)
}

/// Decode before accessing the authenticated session or holder verifier.
pub fn decode_wallet_session_transition_request(
    bytes: &[u8],
) -> ProtoResult<pb::WalletSessionTransitionRequest> {
    let request = decode_message_with_limit(bytes, MAX_TRANSITION_BYTES)?;
    validate_wallet_session_transition_request(&request)?;
    Ok(request)
}

/// Validate the selected action, exact revision, and unlock proof framing.
pub fn validate_wallet_session_transition_request(
    request: &pb::WalletSessionTransitionRequest,
) -> ProtoResult<()> {
    use pb::wallet_session_transition_request::Action;

    let expected = match request.action.as_ref().ok_or_else(invalid)? {
        Action::Close(close) => close.expected_revision.as_option(),
        Action::Lock(lock) => lock.expected_revision.as_option(),
        Action::Unlock(unlock) => {
            if unlock.holder_authorization.is_empty()
                || unlock.holder_authorization.len() > MAX_WALLET_OPEN_AUTHORIZATION_BYTES
            {
                return Err(invalid());
            }
            unlock.expected_revision.as_option()
        }
    };
    revision(expected).map(|_| ())
}

/// Encode the generated committed snapshot or typed rejection.
pub fn encode_wallet_session_transition_response(
    response: &pb::WalletSessionTransitionResponse,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_response(response)?;
    encode_message_with_limit(response, MAX_RESPONSE_BYTES)
}

/// Decode the result of a protected transition before projecting it to an SDK.
pub fn decode_wallet_session_transition_response(
    bytes: &[u8],
) -> ProtoResult<pb::WalletSessionTransitionResponse> {
    let response = decode_message_with_limit(bytes, MAX_RESPONSE_BYTES)?;
    validate_response(&response)?;
    Ok(response)
}

/// Encode the record that belongs to the protected open journal.
pub fn encode_wallet_managed_session_record(
    record: &pb::WalletManagedSessionRecord,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_wallet_managed_session_record(record)?;
    encode_message_with_limit(record, MAX_RECORD_BYTES)
}

/// Decode a protected journal record before applying a session action.
pub fn decode_wallet_managed_session_record(
    bytes: &[u8],
) -> ProtoResult<pb::WalletManagedSessionRecord> {
    let record = decode_message_with_limit(bytes, MAX_RECORD_BYTES)?;
    validate_wallet_managed_session_record(&record)?;
    Ok(record)
}

/// Validate the journal shape before comparing it to trusted open coordinates.
pub fn validate_wallet_managed_session_record(
    record: &pb::WalletManagedSessionRecord,
) -> ProtoResult<()> {
    let binding = record.binding.as_option().ok_or_else(invalid)?;
    validate_wallet_managed_session_binding(binding)?;
    let snapshot = record.snapshot.as_option().ok_or_else(invalid)?;
    let changed_at = validate_snapshot(snapshot)?;
    if changed_at < time(binding.authenticated_at.as_option())?
        || changed_at >= time(binding.expires_at.as_option())?
    {
        return Err(invalid());
    }
    Ok(())
}

/// Validate the shape of the original open coordinates. Only the host's
/// protected journal establishes that the attempt was durably redeemed.
pub fn validate_wallet_managed_session_binding(
    binding: &pb::WalletOpenSessionBinding,
) -> ProtoResult<()> {
    NonEmptyIdentifier::try_from(binding.wallet_instance_id.as_str()).map_err(|_| invalid())?;
    KeyHandleId::try_from(binding.holder_key_handle_id.as_str()).map_err(|_| invalid())?;
    validate_token(&binding.attempt_id)?;
    validate_token(&binding.installation_generation)?;
    revision(binding.lifecycle_revision.as_option())?;
    if time(binding.authenticated_at.as_option())? >= time(binding.expires_at.as_option())? {
        return Err(invalid());
    }
    Ok(())
}

fn validate_response(response: &pb::WalletSessionTransitionResponse) -> ProtoResult<()> {
    use pb::wallet_session_transition_response::Outcome;

    match response.outcome.as_ref().ok_or_else(invalid)? {
        Outcome::Session(session) => validate_snapshot(session).map(|_| ()),
        Outcome::Error(reason) => match reason.as_known() {
            None | Some(pb::WalletSessionErrorReason::Unspecified) => Err(invalid()),
            Some(_) => Ok(()),
        },
    }
}

fn validate_snapshot(snapshot: &pb::WalletSessionSnapshot) -> ProtoResult<i64> {
    let sequence = revision(snapshot.revision.as_option())?;
    match snapshot.state.as_known() {
        Some(pb::WalletSessionState::Active) if snapshot.unlock_challenge.is_empty() => {}
        Some(pb::WalletSessionState::Locked) if sequence > 1 => {
            validate_token(&snapshot.unlock_challenge)?;
        }
        Some(pb::WalletSessionState::Closed)
            if sequence > 1 && snapshot.unlock_challenge.is_empty() => {}
        _ => return Err(invalid()),
    }
    time(snapshot.changed_at.as_option())
}

fn validate_token(bytes: &[u8]) -> ProtoResult<()> {
    if bytes.len() != WALLET_OPEN_BINDING_BYTES || bytes.iter().all(|byte| *byte == 0) {
        return Err(invalid());
    }
    Ok(())
}

fn revision(value: Option<&pb::RecordRevision>) -> ProtoResult<u64> {
    match value {
        Some(value) if value.value != 0 => Ok(value.value),
        _ => Err(invalid()),
    }
}

fn time(value: Option<&pb::UnixTimestamp>) -> ProtoResult<i64> {
    Ok(unix_timestamp_from_proto(value.ok_or_else(invalid)?)?.as_seconds())
}

const fn invalid() -> ProtoError {
    ProtoError::new(ProtoErrorReason::InvalidDto)
}
