// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded framing for the standalone Wallet Provider revocation contract.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_types::{NonEmptyIdentifier, UnixTimestamp};
use zeroize::Zeroizing;

use crate::decode::decode_message_with_limit;
use crate::encode::encode_message_with_limit;
use crate::{ProtoError, ProtoErrorReason, ProtoResult};

const BINDING_BYTES: usize = 32;
const MAX_STATUS_LIST_URI_BYTES: usize = 4_096;
const MAX_AUTHENTICATION_BYTES: usize = 4_096;
const MAX_REVOCATION_FRAME_BYTES: usize = 16 * 1_024;
const MAX_PUBLICATION_CLAIMS_BYTES: usize = 8 * 1_024;

/// Validate commit framing before matching the authenticated WIA reference.
pub fn validate_commit_wallet_attestation_revocation_request(
    request: &pb::CommitWalletAttestationRevocationRequest,
) -> ProtoResult<()> {
    validate_request(request.intent.as_option(), &request.actor_authorization)
}

/// Encode a commit request. Shape validation conveys no write authority.
pub fn encode_commit_wallet_attestation_revocation_request(
    request: &pb::CommitWalletAttestationRevocationRequest,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_commit_wallet_attestation_revocation_request(request)?;
    encode_message_with_limit(request, MAX_REVOCATION_FRAME_BYTES)
}

/// Decode a commit request under the provider frame budget.
pub fn decode_commit_wallet_attestation_revocation_request(
    wire: &[u8],
) -> ProtoResult<pb::CommitWalletAttestationRevocationRequest> {
    let request = decode_message_with_limit(wire, MAX_REVOCATION_FRAME_BYTES)?;
    validate_commit_wallet_attestation_revocation_request(&request)?;
    Ok(request)
}

/// Check the shape of a read-only attempt recovery request.
pub fn validate_get_wallet_attestation_revocation_request(
    request: &pb::GetWalletAttestationRevocationRequest,
) -> ProtoResult<()> {
    validate_request(request.intent.as_option(), &request.actor_authorization)
}

/// Encode an authorized provider's exact attempt recovery request.
pub fn encode_get_wallet_attestation_revocation_request(
    request: &pb::GetWalletAttestationRevocationRequest,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_get_wallet_attestation_revocation_request(request)?;
    encode_message_with_limit(request, MAX_REVOCATION_FRAME_BYTES)
}

/// Decode a read-only attempt recovery request under the provider frame budget.
pub fn decode_get_wallet_attestation_revocation_request(
    wire: &[u8],
) -> ProtoResult<pb::GetWalletAttestationRevocationRequest> {
    let request = decode_message_with_limit(wire, MAX_REVOCATION_FRAME_BYTES)?;
    validate_get_wallet_attestation_revocation_request(&request)?;
    Ok(request)
}

/// Encode the provider's publication claims in field-number order for receipt
/// authentication. Use the publication message's `TYPE_URL` as the signature
/// domain and these bytes as its authenticated payload.
pub fn encode_wallet_attestation_revocation_publication(
    publication: &pb::WalletAttestationRevocationPublication,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_publication(publication)?;
    encode_message_with_limit(publication, MAX_PUBLICATION_CLAIMS_BYTES)
}

/// Encode a provider response correlated to the exact submitted intent.
pub fn encode_wallet_attestation_revocation_response(
    response: &pb::WalletAttestationRevocationResponse,
    expected: &pb::WalletAttestationRevocationIntent,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_wallet_attestation_revocation_response(response, expected)?;
    encode_message_with_limit(response, MAX_REVOCATION_FRAME_BYTES)
}

/// Decode a response before verifying the provider's publication evidence.
pub fn decode_wallet_attestation_revocation_response(
    wire: &[u8],
    expected: &pb::WalletAttestationRevocationIntent,
) -> ProtoResult<pb::WalletAttestationRevocationResponse> {
    let response = decode_message_with_limit(wire, MAX_REVOCATION_FRAME_BYTES)?;
    validate_wallet_attestation_revocation_response(&response, expected)?;
    Ok(response)
}

/// Validate response shape and reject any pending or published result for a
/// different intent, including one from the same provider and list.
pub fn validate_wallet_attestation_revocation_response(
    response: &pb::WalletAttestationRevocationResponse,
    expected: &pb::WalletAttestationRevocationIntent,
) -> ProtoResult<()> {
    use pb::wallet_attestation_revocation_response::Outcome;

    validate_intent(expected)?;
    let intent = match response.outcome.as_ref().ok_or_else(invalid)? {
        Outcome::Pending(pending) => pending.intent.as_option().ok_or_else(invalid)?,
        Outcome::Receipt(receipt) => {
            return validate_wallet_attestation_revocation_receipt(receipt, expected);
        }
        Outcome::Failure(reason) => {
            return match reason.as_known() {
                None | Some(pb::WalletAttestationRevocationFailureReason::Unspecified) => {
                    Err(invalid())
                }
                Some(_) => Ok(()),
            };
        }
    };
    if intent != expected {
        return Err(invalid());
    }
    Ok(())
}

/// Validate the receipt's shape and intent before authenticating its proof.
pub fn validate_wallet_attestation_revocation_receipt(
    receipt: &pb::WalletAttestationRevocationReceipt,
    expected: &pb::WalletAttestationRevocationIntent,
) -> ProtoResult<()> {
    validate_authentication(&receipt.provider_authentication)?;
    let publication = receipt.publication.as_option().ok_or_else(invalid)?;
    if validate_publication(publication)? != expected {
        return Err(invalid());
    }
    Ok(())
}

/// Reject a stored assignment without an exact target and known live state.
pub fn validate_wallet_attestation_assignment_record(
    record: &pb::WalletAttestationAssignmentRecord,
) -> ProtoResult<()> {
    validate_target(record.target.as_option().ok_or_else(invalid)?)?;
    match record.state.as_known() {
        Some(
            pb::WalletAttestationAssignmentState::Active
            | pb::WalletAttestationAssignmentState::Revoked,
        ) => Ok(()),
        None | Some(pb::WalletAttestationAssignmentState::Unspecified) => Err(invalid()),
    }
}

/// Encode an assignment for the provider's protected assignment store.
pub fn encode_wallet_attestation_assignment_record(
    record: &pb::WalletAttestationAssignmentRecord,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_wallet_attestation_assignment_record(record)?;
    encode_message_with_limit(record, MAX_REVOCATION_FRAME_BYTES)
}

/// Decode an assignment obtained from the provider's protected store.
pub fn decode_wallet_attestation_assignment_record(
    wire: &[u8],
) -> ProtoResult<pb::WalletAttestationAssignmentRecord> {
    let record = decode_message_with_limit(wire, MAX_REVOCATION_FRAME_BYTES)?;
    validate_wallet_attestation_assignment_record(&record)?;
    Ok(record)
}

/// Validate protected replay state and its original commit time.
pub fn validate_wallet_attestation_revocation_record(
    record: &pb::WalletAttestationRevocationRecord,
) -> ProtoResult<()> {
    let intent = record.intent.as_option().ok_or_else(invalid)?;
    validate_intent(intent)?;
    UnixTimestamp::from_seconds(record.committed_at_unix).map_err(|_| invalid())?;
    if record.committed_at_unix == 0 {
        return Err(invalid());
    }
    if let Some(receipt) = record.receipt.as_option() {
        validate_wallet_attestation_revocation_receipt(receipt, intent)?;
        let publication = receipt.publication.as_option().ok_or_else(invalid)?;
        if publication.published_at_unix < record.committed_at_unix {
            return Err(invalid());
        }
    }
    Ok(())
}

/// Encode the original attempt and its optional verified acknowledgement.
pub fn encode_wallet_attestation_revocation_record(
    record: &pb::WalletAttestationRevocationRecord,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    validate_wallet_attestation_revocation_record(record)?;
    encode_message_with_limit(record, MAX_REVOCATION_FRAME_BYTES)
}

/// Decode replay state before resuming publication or returning a receipt.
pub fn decode_wallet_attestation_revocation_record(
    wire: &[u8],
) -> ProtoResult<pb::WalletAttestationRevocationRecord> {
    let record = decode_message_with_limit(wire, MAX_REVOCATION_FRAME_BYTES)?;
    validate_wallet_attestation_revocation_record(&record)?;
    Ok(record)
}

fn validate_request(
    intent: Option<&pb::WalletAttestationRevocationIntent>,
    actor_authorization: &[u8],
) -> ProtoResult<()> {
    validate_authentication(actor_authorization)?;
    validate_intent(intent.ok_or_else(invalid)?)
}

fn validate_publication(
    publication: &pb::WalletAttestationRevocationPublication,
) -> ProtoResult<&pb::WalletAttestationRevocationIntent> {
    let intent = publication.intent.as_option().ok_or_else(invalid)?;
    validate_intent(intent)?;
    validate_binding(&publication.status_list_sha256)?;
    let published_at =
        UnixTimestamp::from_seconds(publication.published_at_unix).map_err(|_| invalid())?;
    if publication.publication_revision == 0 || published_at.as_seconds() == 0 {
        return Err(invalid());
    }
    Ok(intent)
}

fn validate_intent(intent: &pb::WalletAttestationRevocationIntent) -> ProtoResult<()> {
    let target = intent.target.as_option().ok_or_else(invalid)?;
    validate_target(target)?;
    validate_binding(&intent.actor_scope_sha256)?;
    validate_binding(&intent.idempotency_key)
}

fn validate_target(target: &pb::WalletAttestationRevocationTarget) -> ProtoResult<()> {
    NonEmptyIdentifier::try_from(target.wallet_unit_id.as_str()).map_err(|_| invalid())?;
    for binding in [
        &target.provider_trust_source_id,
        &target.attestation_signer_spki_sha256,
        &target.attestation_sha256,
    ] {
        validate_binding(binding)?;
    }
    // The authenticated reference validates the URL. Preserve its exact bytes
    // here, with no normalization or transport interpretation at this layer.
    if target.status_list_uri.is_empty()
        || target.status_list_uri.len() > MAX_STATUS_LIST_URI_BYTES
        || target.status_list_index.is_none()
        || target.assignment_revision == 0
    {
        return Err(invalid());
    }
    Ok(())
}

fn validate_binding(bytes: &[u8]) -> ProtoResult<()> {
    if bytes.len() != BINDING_BYTES || bytes.iter().all(|byte| *byte == 0) {
        return Err(invalid());
    }
    Ok(())
}

fn validate_authentication(bytes: &[u8]) -> ProtoResult<()> {
    if bytes.is_empty() || bytes.len() > MAX_AUTHENTICATION_BYTES {
        return Err(invalid());
    }
    Ok(())
}

const fn invalid() -> ProtoError {
    ProtoError::new(ProtoErrorReason::InvalidDto)
}
