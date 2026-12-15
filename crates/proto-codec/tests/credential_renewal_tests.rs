// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Checks for canonical renewal checkpoints and their independent framing.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::{
    credential_refresh::{
        decode_credential_refresh_checkpoint, encode_credential_refresh_checkpoint,
    },
    credential_renewal::{
        decode_credential_renewal_checkpoint, encode_credential_renewal_checkpoint,
        validate_credential_renewal_transition,
    },
    ProtoError, ProtoErrorReason, ProtoResult,
};

#[test]
fn renewal_checkpoint_round_trips_only_with_its_original_operation_and_receipt() -> ProtoResult<()>
{
    let target = renewal_target();
    let prepared = pb::CredentialRenewalCheckpoint::default().with_stage(target.clone().into());
    let operation = renewal_operation(target);
    let challenged =
        pb::CredentialRenewalCheckpoint::default().with_stage(operation.clone().into());
    let committed =
        pb::CredentialRenewalCheckpoint::default().with_stage(receipt(operation.clone()).into());
    validate_credential_renewal_transition(None, &prepared)?;
    validate_credential_renewal_transition(Some(&prepared), &challenged)?;
    validate_credential_renewal_transition(Some(&challenged), &committed)?;
    validate_credential_renewal_transition(Some(&committed), &committed)?;
    let original = encode_credential_renewal_checkpoint(&committed)?;
    assert!(decode_credential_renewal_checkpoint(&original)? == committed);

    let altered = pb::CredentialRenewalCheckpoint::default()
        .with_stage(receipt(operation.with_operation_reference(vec![0x99; 32])).into());
    assert_eq!(
        validate_credential_renewal_transition(Some(&challenged), &altered),
        Err(invalid())
    );
    let mut duplicate = original.clone();
    duplicate.extend_from_slice(&original);
    assert!(matches!(
        decode_credential_renewal_checkpoint(&duplicate),
        Err(error) if error.reason == ProtoErrorReason::InvalidDto
    ));
    Ok(())
}

#[test]
fn renewal_receipt_requires_early_issuer_commit_and_extended_expiry() {
    let valid = receipt(renewal_operation(renewal_target()));
    for invalid_receipt in [
        valid
            .clone()
            .with_issuer_committed_at(pb::UnixTimestamp { seconds: 50 }),
        valid
            .clone()
            .with_successor_expires_at(pb::UnixTimestamp { seconds: 50 }),
        valid.with_successor_sha256(vec![1; 32]),
    ] {
        let checkpoint =
            pb::CredentialRenewalCheckpoint::default().with_stage(invalid_receipt.into());
        assert!(matches!(
            encode_credential_renewal_checkpoint(&checkpoint),
            Err(error) if error.reason == ProtoErrorReason::InvalidDto
        ));
    }
}

#[test]
fn refresh_wire_and_renewal_wire_cannot_share_a_protected_checkpoint() -> ProtoResult<()> {
    let refresh_target = pb::CredentialRefreshTarget::default()
        .with_wallet_instance_id("wallet-a")
        .with_holder_key_handle_id("holder-a")
        .with_credential_id("credential-a")
        .with_expected_revision(pb::RecordRevision { value: 7 })
        .with_predecessor_sha256(vec![1; 32])
        .with_issuer_audience("https://issuer.example")
        .with_idempotency_key("stable-renewal_1")
        .with_issuer_intent_sha256(vec![2; 32]);
    let refresh = pb::CredentialRefreshCheckpoint::default().with_stage(refresh_target.into());
    assert!(matches!(
        decode_credential_renewal_checkpoint(&encode_credential_refresh_checkpoint(&refresh)?),
        Err(error) if error.reason == ProtoErrorReason::InvalidDto
    ));
    let renewal = pb::CredentialRenewalCheckpoint::default().with_stage(renewal_target().into());
    assert!(matches!(
        decode_credential_refresh_checkpoint(&encode_credential_renewal_checkpoint(&renewal)?),
        Err(error) if error.reason == ProtoErrorReason::UnknownFieldLimitExceeded
    ));
    Ok(())
}

fn renewal_target() -> pb::CredentialRenewalTarget {
    pb::CredentialRenewalTarget::default()
        .with_wallet_instance_id("wallet-a")
        .with_holder_key_handle_id("holder-a")
        .with_credential_id("credential-a")
        .with_expected_revision(pb::RecordRevision { value: 7 })
        .with_predecessor_sha256(vec![1; 32])
        .with_issuer_audience("https://issuer.example")
        .with_idempotency_key("stable-renewal_1")
        .with_issuer_intent_sha256(vec![2; 32])
        .with_predecessor_expires_at(pb::UnixTimestamp { seconds: 50 })
}

fn renewal_operation(target: pb::CredentialRenewalTarget) -> pb::CredentialRenewalOperation {
    pb::CredentialRenewalOperation::default()
        .with_target(target)
        .with_operation_reference(vec![3; 32])
}

fn receipt(operation: pb::CredentialRenewalOperation) -> pb::CredentialRenewalCommit {
    pb::CredentialRenewalCommit::default()
        .with_operation(operation)
        .with_successor_sha256(vec![4; 32])
        .with_issuer_receipt_sha256(vec![5; 32])
        .with_committed_revision(pb::RecordRevision { value: 8 })
        .with_issuer_committed_at(pb::UnixTimestamp { seconds: 49 })
        .with_successor_expires_at(pb::UnixTimestamp { seconds: 80 })
}

const fn invalid() -> ProtoError {
    ProtoError::new(ProtoErrorReason::InvalidDto)
}
