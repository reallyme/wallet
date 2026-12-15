// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Canonical operation-journal bindings and adversarial decode coverage.

#![allow(clippy::expect_used)]

use buffa::{Message, MessageField};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::{
    operation_replay::{
        committed_import_binding, decode_operation_replay_record, encode_operation_replay_record,
        MAX_OPERATION_REPLAY_RECORD_BYTES,
    },
    ProtoErrorReason,
};

fn record() -> pb::OperationReplayRecord {
    pb::OperationReplayRecord {
        schema_version: 1,
        request_digest: vec![7; 32].into(),
        outcome: Some(
            pb::ConsumedPresentationClaim {
                copy_id: "copy".into(),
            }
            .into(),
        ),
        committed_credential_revision: MessageField::default(),
    }
}

fn import_record(credential_id: &str) -> pb::OperationReplayRecord {
    let result = pb::WalletOperationResult {
        result: Some(
            pb::ImportCredentialResponse {
                credential_id: credential_id.to_owned().into(),
            }
            .into(),
        ),
    };
    let response = pb::WalletOperationResponse {
        outcome: Some(result.into()),
    };
    let mut replay = record();
    replay.outcome = Some(response.into());
    replay
}

#[test]
fn canonical_record_round_trips_and_rejects_missing_bindings() {
    let expected = record();
    let encoded = encode_operation_replay_record(&expected).expect("encode");
    // Pin the persisted wire representation independently of the decoder.
    let mut golden = vec![0x08, 0x01, 0x12, 0x20];
    golden.extend_from_slice(&[7; 32]);
    golden.extend_from_slice(b"\x22\x06\x0a\x04copy");
    assert_eq!(encoded.as_slice(), golden.as_slice());
    assert_eq!(
        decode_operation_replay_record(&encoded).expect("decode"),
        expected
    );
    for version in [0, 2, u32::MAX] {
        let mut invalid = record();
        invalid.schema_version = version;
        assert_eq!(
            encode_operation_replay_record(&invalid)
                .expect_err("version")
                .reason,
            ProtoErrorReason::InvalidDto
        );
    }
    for length in [0, 1, 31, 33, 64] {
        let mut invalid = record();
        invalid.request_digest = vec![7; length].into();
        assert_eq!(
            encode_operation_replay_record(&invalid)
                .expect_err("digest")
                .reason,
            ProtoErrorReason::InvalidDto
        );
    }
    let mut invalid = record();
    invalid.outcome = None;
    assert_eq!(
        encode_operation_replay_record(&invalid)
            .expect_err("outcome")
            .reason,
        ProtoErrorReason::InvalidDto
    );
}

#[test]
fn record_rejects_unknown_truncated_oversized_and_noncanonical_bytes() {
    let bytes = encode_operation_replay_record(&record()).expect("encode");
    for end in 0..bytes.len() {
        assert!(decode_operation_replay_record(&bytes[..end]).is_err());
    }
    let mut unknown = bytes.to_vec();
    unknown.extend_from_slice(&[0x78, 1]);
    assert!(decode_operation_replay_record(&unknown).is_err());
    let mut duplicate = bytes.to_vec();
    duplicate.extend_from_slice(&[0x08, 0x01]);
    assert!(decode_operation_replay_record(&duplicate).is_err());
    let mut noncanonical = vec![0x08, 0x81, 0x00];
    noncanonical.extend_from_slice(&bytes[2..]);
    assert!(decode_operation_replay_record(&noncanonical).is_err());
    assert_eq!(
        decode_operation_replay_record(&vec![0; MAX_OPERATION_REPLAY_RECORD_BYTES + 1])
            .expect_err("bound")
            .reason,
        ProtoErrorReason::MessageTooLarge
    );
}

#[test]
fn consumed_copy_identifiers_and_responses_must_be_valid() {
    for id in ["", "../copy", "bad\0copy"] {
        let mut invalid = record();
        invalid.outcome = Some(pb::ConsumedPresentationClaim { copy_id: id.into() }.into());
        assert!(encode_operation_replay_record(&invalid).is_err());
    }
    let mut invalid = record();
    invalid.outcome = Some(pb::WalletOperationResponse::default().into());
    assert_eq!(
        encode_operation_replay_record(&invalid)
            .expect_err("empty response")
            .reason,
        ProtoErrorReason::InvalidDto
    );
}

#[test]
fn revision_is_recoverable_without_changing_the_import_sdk_response() {
    let old = import_record("credential-1");
    let old_bytes = encode_operation_replay_record(&old).expect("encode legacy import");
    let legacy = decode_operation_replay_record(&old_bytes).expect("decode legacy import");
    assert_eq!(legacy, old);
    assert!(matches!(committed_import_binding(&legacy), Err(error)
        if error.reason == ProtoErrorReason::InvalidDto));

    let mut original = old;
    original.committed_credential_revision = MessageField::some(pb::RecordRevision { value: 17 });
    let bytes = encode_operation_replay_record(&original).expect("encode protected import");
    let restored = decode_operation_replay_record(&bytes).expect("recover original import");
    assert_eq!(restored.outcome, legacy.outcome);
    let (credential, revision) = committed_import_binding(&restored).expect("committed binding");
    assert_eq!(credential.as_str(), "credential-1");
    assert_eq!(revision.value(), 17);

    let mut duplicate = bytes.to_vec();
    duplicate.extend_from_slice(&[0x2a, 0x02, 0x08, 0x12]);
    assert!(
        matches!(decode_operation_replay_record(&duplicate), Err(error)
        if error.reason == ProtoErrorReason::InvalidDto)
    );
}

#[test]
fn committed_revision_requires_a_valid_successful_import() {
    let error_response = pb::WalletOperationResponse {
        outcome: Some(pb::WalletErrorEnvelope::default().into()),
    };
    let another_result = pb::WalletOperationResult {
        result: Some(pb::PutCredentialRecordResponse::default().into()),
    };
    let another_response = pb::WalletOperationResponse {
        outcome: Some(another_result.into()),
    };
    let mut failed_import = record();
    failed_import.outcome = Some(error_response.into());
    let mut other_operation = record();
    other_operation.outcome = Some(another_response.into());

    for (mut invalid, revision) in [
        (record(), 17),
        (failed_import, 17),
        (other_operation, 17),
        (import_record("bad\0credential"), 17),
        (import_record("credential-1"), 0),
    ] {
        invalid.committed_credential_revision =
            MessageField::some(pb::RecordRevision { value: revision });
        assert!(
            matches!(encode_operation_replay_record(&invalid), Err(error)
            if error.reason == ProtoErrorReason::InvalidDto)
        );
        let bytes = invalid.try_encode_to_vec().expect("encode wire fixture");
        assert!(matches!(decode_operation_replay_record(&bytes), Err(error)
            if error.reason == ProtoErrorReason::InvalidDto));
    }
}
