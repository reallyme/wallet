// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use super::{
    decode_replay_record, encode_once_only_replay_record, encode_replay_record, ReplayRecord,
};
use crate::{OperationRequestDigest, RuntimeErrorReason};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::{
    encode::encode_wallet_operation_response, operation_replay::decode_operation_replay_record,
};

#[test]
fn new_response_records_use_the_generated_contract() {
    let result = pb::WalletOperationResult {
        result: Some(pb::DeleteCredentialRecordResponse::default().into()),
    };
    let response = pb::WalletOperationResponse {
        outcome: Some(result.into()),
    };
    let encoded = encode_wallet_operation_response(&response).expect("response");
    let digest = OperationRequestDigest::new([7; 32]);
    let record = encode_replay_record(&digest, &encoded, None).expect("record");
    assert!(decode_operation_replay_record(&record).is_ok());
    assert!(
        matches!(decode_replay_record(&record, &digest), Ok(ReplayRecord::ProtobufResponse(decoded)) if decoded == response)
    );
    let wrong_digest = OperationRequestDigest::new([8; 32]);
    assert!(
        matches!(decode_replay_record(&record, &wrong_digest), Err(error) if error.reason == RuntimeErrorReason::IdempotencyStoreRejected)
    );
}

#[test]
fn protobuf_consumed_copy_marker_never_contains_the_released_copy() {
    let digest = OperationRequestDigest::new([7; 32]);
    let record = encode_once_only_replay_record(&digest, "consumed-copy").expect("marker");
    let decoded = decode_operation_replay_record(&record).expect("protobuf");
    assert!(
        matches!(decoded.outcome.as_ref(), Some(pb::operation_replay_record::Outcome::ConsumedPresentationClaim(claim)) if claim.copy_id.as_str() == "consumed-copy")
    );
    assert!(matches!(
        decode_replay_record(&record, &digest),
        Ok(ReplayRecord::OnceOnlyClaim)
    ));
}

#[test]
fn previously_committed_response_and_consumption_remain_readable() {
    let digest = OperationRequestDigest::new([7; 32]);
    let mut response = b"RMWRP001".to_vec();
    response.extend_from_slice(digest.as_bytes());
    response.push(1);
    assert!(matches!(
        decode_replay_record(&response, &digest),
        Ok(ReplayRecord::Response([1]))
    ));
    let mut consumed = b"RMWRP002".to_vec();
    consumed.extend_from_slice(digest.as_bytes());
    consumed.extend_from_slice(&4_u16.to_le_bytes());
    consumed.extend_from_slice(b"copy");
    assert!(matches!(
        decode_replay_record(&consumed, &digest),
        Ok(ReplayRecord::OnceOnlyClaim)
    ));
    for bytes in [&response, &consumed] {
        let wrong_digest = OperationRequestDigest::new([8; 32]);
        assert!(decode_replay_record(bytes, &wrong_digest).is_err());
    }
    consumed.push(0);
    assert!(decode_replay_record(&consumed, &digest).is_err());
}
