// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded revocation framing and exact publication-receipt correlation.

use buffa::{EnumValue, Message};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::wallet_attestation_revocation::{
    decode_commit_wallet_attestation_revocation_request,
    decode_get_wallet_attestation_revocation_request,
    decode_wallet_attestation_revocation_response,
    encode_commit_wallet_attestation_revocation_request,
    encode_get_wallet_attestation_revocation_request,
    encode_wallet_attestation_revocation_publication,
    encode_wallet_attestation_revocation_response,
};
use reallyme_wallet_proto_codec::{ProtoError, ProtoErrorReason, ProtoResult};

const URI: &str = "https://wallet-provider.example/attestation-status";
// Generated from the v1 schema with Buf's Protobuf encoder.
const PUBLICATION_WIRE_SHA256: [u8; 32] = [
    0x4b, 0xb2, 0x4e, 0x38, 0xe4, 0x34, 0x37, 0xd7, 0x4b, 0x0f, 0x38, 0x41, 0xf0, 0x20, 0xa2, 0xfd,
    0xb4, 0x45, 0xb5, 0x15, 0x43, 0xa9, 0x47, 0xc9, 0xba, 0x2b, 0xbf, 0xae, 0xbd, 0x51, 0xeb, 0xc3,
];

fn intent() -> pb::WalletAttestationRevocationIntent {
    pb::WalletAttestationRevocationIntent::default()
        .with_target(target())
        .with_actor_scope_sha256(vec![4; 32])
        .with_idempotency_key(vec![5; 32])
}

fn target() -> pb::WalletAttestationRevocationTarget {
    pb::WalletAttestationRevocationTarget::default()
        .with_provider_trust_source_id(vec![1; 32])
        .with_attestation_signer_spki_sha256(vec![2; 32])
        .with_wallet_unit_id("wallet-unit-a")
        .with_attestation_sha256(vec![3; 32])
        .with_status_list_uri(URI)
        .with_status_list_index(0)
        .with_assignment_revision(1)
}

fn commit(
    intent: pb::WalletAttestationRevocationIntent,
) -> pb::CommitWalletAttestationRevocationRequest {
    pb::CommitWalletAttestationRevocationRequest::default()
        .with_intent(intent)
        .with_actor_authorization(vec![6])
}

fn publication(
    intent: pb::WalletAttestationRevocationIntent,
) -> pb::WalletAttestationRevocationPublication {
    pb::WalletAttestationRevocationPublication::default()
        .with_intent(intent)
        .with_status_list_sha256(vec![7; 32])
        .with_publication_revision(8)
        .with_published_at_unix(1_800_000_100)
}

fn receipt(
    publication: pb::WalletAttestationRevocationPublication,
) -> pb::WalletAttestationRevocationResponse {
    pb::WalletAttestationRevocationResponse::default().with_outcome(
        pb::WalletAttestationRevocationReceipt::default()
            .with_publication(publication)
            .with_provider_authentication(vec![9])
            .into(),
    )
}

fn reject<T>(result: ProtoResult<T>, reason: ProtoErrorReason) {
    assert_eq!(result.err(), Some(ProtoError::new(reason)));
}

#[test]
fn exact_attempt_round_trips_through_commit_recovery_and_publication() -> ProtoResult<()> {
    let intent = intent();
    let commit = commit(intent.clone());
    let wire = encode_commit_wallet_attestation_revocation_request(&commit)?;
    assert_eq!(
        decode_commit_wallet_attestation_revocation_request(&wire)?,
        commit
    );

    let get = pb::GetWalletAttestationRevocationRequest::default()
        .with_intent(intent.clone())
        .with_actor_authorization(vec![10]);
    let wire = encode_get_wallet_attestation_revocation_request(&get)?;
    assert_eq!(
        decode_get_wallet_attestation_revocation_request(&wire)?,
        get
    );

    let pending = pb::WalletAttestationRevocationResponse::default().with_outcome(
        pb::PendingWalletAttestationRevocation::default()
            .with_intent(intent.clone())
            .into(),
    );
    let publication = publication(intent.clone());
    let canonical = encode_wallet_attestation_revocation_publication(&publication)?;
    assert_eq!(
        crypto_sha2_256::digest(&canonical).as_bytes(),
        &PUBLICATION_WIRE_SHA256
    );
    let denied = pb::WalletAttestationRevocationResponse::default().with_outcome(
        pb::wallet_attestation_revocation_response::Outcome::Failure(
            pb::WalletAttestationRevocationFailureReason::Denied.into(),
        ),
    );
    for response in [pending, receipt(publication), denied] {
        let wire = encode_wallet_attestation_revocation_response(&response, &intent)?;
        assert_eq!(
            decode_wallet_attestation_revocation_response(&wire, &intent)?,
            response
        );
    }
    Ok(())
}

#[test]
fn blank_bindings_missing_index_and_larger_frames_fail_closed() {
    let mut no_index = target();
    no_index.status_list_index = None;
    for request in [
        commit(intent().with_actor_scope_sha256(vec![0; 32])),
        commit(intent().with_idempotency_key(vec![5; 31])),
        commit(intent().with_target(no_index)),
        commit(intent().with_target(target().with_assignment_revision(0))),
        commit(intent().with_target(target().with_wallet_unit_id("../other"))),
        commit(intent()).with_actor_authorization(Vec::new()),
    ] {
        reject(
            decode_commit_wallet_attestation_revocation_request(&request.encode_to_vec()),
            ProtoErrorReason::InvalidDto,
        );
    }
    reject(
        decode_get_wallet_attestation_revocation_request(&vec![0; 16_385]),
        ProtoErrorReason::MessageTooLarge,
    );
}

#[test]
fn recovery_and_mutation_frames_cannot_be_interchanged() -> ProtoResult<()> {
    let get = pb::GetWalletAttestationRevocationRequest::default()
        .with_intent(intent())
        .with_actor_authorization(vec![10]);
    let recovery_wire = encode_get_wallet_attestation_revocation_request(&get)?;
    reject(
        decode_commit_wallet_attestation_revocation_request(&recovery_wire),
        ProtoErrorReason::UnknownFieldLimitExceeded,
    );

    let commit_wire = encode_commit_wallet_attestation_revocation_request(&commit(intent()))?;
    reject(
        decode_get_wallet_attestation_revocation_request(&commit_wire),
        ProtoErrorReason::UnknownFieldLimitExceeded,
    );
    Ok(())
}

#[test]
fn completion_for_another_actor_attempt_assignment_or_entry_is_rejected() {
    let expected = intent();
    for changed in [
        intent().with_actor_scope_sha256(vec![10; 32]),
        intent().with_idempotency_key(vec![10; 32]),
        intent().with_target(target().with_provider_trust_source_id(vec![10; 32])),
        intent().with_target(target().with_attestation_signer_spki_sha256(vec![10; 32])),
        intent().with_target(target().with_wallet_unit_id("wallet-unit-b")),
        intent().with_target(target().with_attestation_sha256(vec![10; 32])),
        intent()
            .with_target(target().with_status_list_uri("https://wallet-provider.example/other")),
        intent().with_target(target().with_status_list_index(1)),
        intent().with_target(target().with_assignment_revision(2)),
    ] {
        let response = receipt(publication(changed));
        reject(
            decode_wallet_attestation_revocation_response(&response.encode_to_vec(), &expected),
            ProtoErrorReason::InvalidDto,
        );
    }
    let pending = pb::WalletAttestationRevocationResponse::default().with_outcome(
        pb::PendingWalletAttestationRevocation::default()
            .with_intent(intent().with_target(target().with_assignment_revision(2)))
            .into(),
    );
    reject(
        encode_wallet_attestation_revocation_response(&pending, &expected),
        ProtoErrorReason::InvalidDto,
    );
}

#[test]
fn invalid_publication_and_unknown_failures_cannot_be_completion() {
    use pb::wallet_attestation_revocation_response::Outcome;

    let expected = intent();
    for response in [
        pb::WalletAttestationRevocationResponse::default(),
        receipt(publication(intent()).with_status_list_sha256(vec![0; 32])),
        receipt(publication(intent()).with_publication_revision(0)),
        receipt(publication(intent()).with_published_at_unix(-1)),
        pb::WalletAttestationRevocationResponse::default().with_outcome(
            pb::WalletAttestationRevocationReceipt::default()
                .with_publication(publication(intent()))
                .into(),
        ),
        pb::WalletAttestationRevocationResponse::default()
            .with_outcome(Outcome::Failure(EnumValue::Unknown(91))),
    ] {
        reject(
            decode_wallet_attestation_revocation_response(&response.encode_to_vec(), &expected),
            ProtoErrorReason::InvalidDto,
        );
    }
}
