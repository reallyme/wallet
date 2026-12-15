// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded SDK command framing for authenticated Wallet Unit open.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_types::NonEmptyIdentifier;
use zeroize::Zeroizing;

use crate::convert::unix_timestamp_from_proto;
use crate::{ProtoError, ProtoErrorReason, ProtoResult};

/// Width of opaque Wallet open identifiers, generations and capabilities.
pub const WALLET_OPEN_BINDING_BYTES: usize = 32;
/// Maximum size of a provider-issued authorization for a single open attempt.
pub const MAX_WALLET_OPEN_AUTHORIZATION_BYTES: usize = 4_096;
const MAX_WALLET_OPEN_REQUEST_BYTES: usize = 4_160;
// A bounded Wallet Unit identifier, a timestamp and their protobuf framing.
const MAX_WALLET_OPEN_RESPONSE_BYTES: usize = 288;

/// Encode a generated open command without interpreting its opaque proof.
pub fn encode_wallet_open_request(
    request: &pb::OpenWalletSessionRequest,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_wallet_open_request(request)?;
    crate::encode::encode_message_with_limit(request, MAX_WALLET_OPEN_REQUEST_BYTES)
}

/// Decode an open command before calling any holder or storage provider.
pub fn decode_wallet_open_request(bytes: &[u8]) -> ProtoResult<pb::OpenWalletSessionRequest> {
    let request = crate::decode::decode_message_with_limit(bytes, MAX_WALLET_OPEN_REQUEST_BYTES)?;
    validate_wallet_open_request(&request)?;
    Ok(request)
}

/// Check the size and shape of an open command inside a provider envelope.
pub fn validate_wallet_open_request(request: &pb::OpenWalletSessionRequest) -> ProtoResult<()> {
    if request.attempt_id.len() != WALLET_OPEN_BINDING_BYTES
        || request.attempt_id.iter().all(|byte| *byte == 0)
        || request.holder_authorization.is_empty()
        || request.holder_authorization.len() > MAX_WALLET_OPEN_AUTHORIZATION_BYTES
    {
        return Err(ProtoError::new(ProtoErrorReason::InvalidDto));
    }
    Ok(())
}

/// Encode the SDK completion outcome under its small public wire limit.
pub fn encode_wallet_open_response(
    response: &pb::OpenWalletSessionResponse,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_wallet_open_response(response)?;
    crate::encode::encode_message_with_limit(response, MAX_WALLET_OPEN_RESPONSE_BYTES)
}

/// Decode SDK completion metadata or a typed failure. Decoding carries no
/// authority to access Wallet inventory, sign or disclose credentials.
pub fn decode_wallet_open_response(bytes: &[u8]) -> ProtoResult<pb::OpenWalletSessionResponse> {
    let response = crate::decode::decode_message_with_limit(bytes, MAX_WALLET_OPEN_RESPONSE_BYTES)?;
    validate_wallet_open_response(&response)?;
    Ok(response)
}

fn validate_wallet_open_response(response: &pb::OpenWalletSessionResponse) -> ProtoResult<()> {
    use pb::open_wallet_session_response::Outcome;

    let invalid = || ProtoError::new(ProtoErrorReason::InvalidDto);
    match response.outcome.as_ref().ok_or_else(invalid)? {
        Outcome::Result(result) => {
            NonEmptyIdentifier::try_from(result.wallet_instance_id.as_str())
                .map_err(|_| invalid())?;
            let expiry = result.expires_at.as_option().ok_or_else(invalid)?;
            // Even an open at the Unix epoch must have a positive lifetime.
            if unix_timestamp_from_proto(expiry)?.as_seconds() == 0 {
                return Err(invalid());
            }
            Ok(())
        }
        Outcome::Error(reason) => match reason.as_known() {
            None | Some(pb::WalletOpenSessionErrorReason::Unspecified) => Err(invalid()),
            Some(_) => Ok(()),
        },
    }
}
