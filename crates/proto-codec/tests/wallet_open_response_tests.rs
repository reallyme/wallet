// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wire vectors and boundary validation for the generated Wallet Open outcome.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::wallet_open::{
    decode_wallet_open_response, encode_wallet_open_response,
};
use reallyme_wallet_proto_codec::{ProtoErrorReason, ProtoResult};
use reallyme_wallet_types::MAX_SAFE_UNIX_TIMESTAMP_SECONDS;

use pb::open_wallet_session_response::Outcome;

fn opened(wallet_id: &str, expires_at: Option<i64>) -> pb::OpenWalletSessionResponse {
    pb::OpenWalletSessionResponse {
        outcome: Some(
            pb::OpenWalletSessionResult {
                wallet_instance_id: wallet_id.into(),
                expires_at: expires_at
                    .map(|seconds| pb::UnixTimestamp { seconds })
                    .into(),
            }
            .into(),
        ),
    }
}

#[test]
fn completion_wire_vectors_carry_only_metadata_or_the_typed_reason() -> ProtoResult<()> {
    let result = opened("wallet-unit-1", Some(110));
    let failure = pb::OpenWalletSessionResponse {
        outcome: Some(Outcome::Error(
            pb::WalletOpenSessionErrorReason::Replay.into(),
        )),
    };

    for (response, vector) in [
        (
            result,
            b"\x0a\x13\x0a\x0dwallet-unit-1\x12\x02\x08\x6e".as_slice(),
        ),
        (failure, b"\x10\x04".as_slice()),
    ] {
        assert_eq!(encode_wallet_open_response(&response)?.as_slice(), vector);
        assert_eq!(decode_wallet_open_response(vector)?, response);
    }
    Ok(())
}

#[test]
fn completion_accepts_the_maximum_wallet_identifier_and_timestamp() -> ProtoResult<()> {
    let result = opened(&"w".repeat(256), Some(MAX_SAFE_UNIX_TIMESTAMP_SECONDS));
    let encoded = encode_wallet_open_response(&result)?;
    assert_eq!(decode_wallet_open_response(&encoded)?, result);
    Ok(())
}

#[test]
fn completion_refuses_incomplete_and_invalid_metadata() {
    for result in [
        pb::OpenWalletSessionResponse::default(),
        opened("", Some(110)),
        opened("../wallet", Some(110)),
        opened(&"w".repeat(257), Some(110)),
        opened("wallet-unit-1", None),
        opened("wallet-unit-1", Some(0)),
        opened("wallet-unit-1", Some(-1)),
        opened("wallet-unit-1", Some(i64::MAX)),
        pb::OpenWalletSessionResponse {
            outcome: Some(Outcome::Error(
                pb::WalletOpenSessionErrorReason::Unspecified.into(),
            )),
        },
    ] {
        assert!(matches!(
            encode_wallet_open_response(&result),
            Err(error) if error.reason == ProtoErrorReason::InvalidDto
        ));
    }
}

#[test]
fn completion_decode_rejects_malformed_oversized_and_unknown_outcomes() {
    for (wire, expected) in [
        (b"".as_slice(), ProtoErrorReason::InvalidDto),
        (b"\x0a\x00".as_slice(), ProtoErrorReason::InvalidDto),
        (b"\x10\x00".as_slice(), ProtoErrorReason::InvalidDto),
        (b"\x10\x7f".as_slice(), ProtoErrorReason::InvalidDto),
        (b"\x0a\x02\x0a".as_slice(), ProtoErrorReason::TruncatedInput),
        ([0_u8; 289].as_slice(), ProtoErrorReason::MessageTooLarge),
    ] {
        assert!(matches!(
            decode_wallet_open_response(wire),
            Err(error) if error.reason == expected
        ));
    }
}
