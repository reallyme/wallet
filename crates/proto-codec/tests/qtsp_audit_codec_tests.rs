// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounds and deterministic key semantics for the protected QTSP protobuf.

use buffa::MessageField;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::convert::qtsp_decision_record_to_proto;
use reallyme_wallet_proto_codec::policy_records::{
    decode_qtsp_decision_audit_record, encode_qtsp_decision_audit_key,
    encode_qtsp_decision_audit_record, qtsp_decision_audit_key,
};
use reallyme_wallet_proto_codec::{ProtoError, ProtoErrorReason};
use reallyme_wallet_types::{
    DecisionOutcome, NonEmptyIdentifier, QtspDecisionKind, QtspDecisionRecord, UnixTimestamp,
    WalletTypesError, MAX_QTSP_DECISION_RECEIPT_BYTES,
};
use zeroize::ZeroizeOnDrop;

#[derive(Debug, thiserror::Error)]
enum TestError {
    #[error("protobuf")]
    Proto(#[from] ProtoError),
    #[error("Wallet fixture")]
    Wallet(#[from] WalletTypesError),
}

#[test]
fn receipt_audit_messages_are_zeroizing_and_round_trip_at_the_size_limit() -> Result<(), TestError>
{
    fn requires_zeroize<T: ZeroizeOnDrop>() {}
    requires_zeroize::<pb::QtspDecisionAuditKey>();
    requires_zeroize::<pb::QtspDecisionAuditRecord>();

    let mut message = audit_message()?;
    message
        .signed_receipt
        .resize(MAX_QTSP_DECISION_RECEIPT_BYTES, 0xa5);
    let encoded = encode_qtsp_decision_audit_record(&message)?;
    assert_eq!(decode_qtsp_decision_audit_record(&encoded)?, message);
    Ok(())
}

#[test]
fn invalid_bounded_and_noncanonical_audit_records_fail_closed() -> Result<(), TestError> {
    let mut message = audit_message()?;
    let encoded = encode_qtsp_decision_audit_record(&message)?;
    let mut duplicate = encoded.clone();
    duplicate.extend_from_slice(&encoded);
    assert!(matches!(
        decode_qtsp_decision_audit_record(&duplicate),
        Err(error) if error.reason == ProtoErrorReason::InvalidDto
    ));
    let mut unknown = encoded.clone();
    unknown.extend_from_slice(&[0x30, 1]);
    assert!(matches!(
        decode_qtsp_decision_audit_record(&unknown),
        Err(error) if error.reason == ProtoErrorReason::UnknownFieldLimitExceeded
    ));
    message
        .signed_receipt
        .resize(MAX_QTSP_DECISION_RECEIPT_BYTES + 1, 0xa5);
    assert!(matches!(
        encode_qtsp_decision_audit_record(&message),
        Err(error) if error.reason == ProtoErrorReason::InvalidDto
    ));
    let over_limit = vec![0; MAX_QTSP_DECISION_RECEIPT_BYTES + 2048];
    assert!(matches!(
        decode_qtsp_decision_audit_record(&over_limit),
        Err(error) if error.reason == ProtoErrorReason::MessageTooLarge
    ));
    Ok(())
}

#[test]
fn audit_key_scopes_the_wallet_and_excludes_outcome() -> Result<(), TestError> {
    let wallet = NonEmptyIdentifier::try_from("unit")?;
    let other = NonEmptyIdentifier::try_from("other")?;
    let mut decision = decision()?;
    let same_key = encode_qtsp_decision_audit_key(&qtsp_decision_audit_key(&wallet, &decision)?)?;
    decision.outcome = DecisionOutcome::Reject;
    let rejected_key =
        encode_qtsp_decision_audit_key(&qtsp_decision_audit_key(&wallet, &decision)?)?;
    let other_key = encode_qtsp_decision_audit_key(&qtsp_decision_audit_key(&other, &decision)?)?;
    assert_eq!(same_key, rejected_key);
    assert_ne!(same_key, other_key);
    Ok(())
}

fn audit_message() -> Result<pb::QtspDecisionAuditRecord, TestError> {
    Ok(pb::QtspDecisionAuditRecord {
        decision: MessageField::some(qtsp_decision_record_to_proto(&decision()?)),
        wallet_instance_id: "unit".to_owned(),
        policy_sha256: vec![1; 32],
        evidence_sha256: vec![2; 32],
        signed_receipt: vec![3; 32],
        __buffa_unknown_fields: Default::default(),
    })
}

fn decision() -> Result<QtspDecisionRecord, TestError> {
    Ok(QtspDecisionRecord {
        kind: QtspDecisionKind::QualifiedElectronicSignature,
        outcome: DecisionOutcome::Accept,
        input_sha256_b64url: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
        decided_at: UnixTimestamp::from_seconds(5)?,
    })
}
