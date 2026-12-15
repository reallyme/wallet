// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wallet session control Protobuf wire compatibility and validation tests.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::wallet_session::{
    decode_wallet_session_transition_request, decode_wallet_session_transition_response,
    encode_wallet_session_transition_request, encode_wallet_session_transition_response,
};
use reallyme_wallet_proto_codec::ProtoResult;

// SHA-256 of Buf's Protobuf encoding for an unlock at revision 42 with the
// exact synthetic holder proof below.
const UNLOCK_WIRE_SHA256: [u8; 32] = [
    0x2b, 0x71, 0x1c, 0x6a, 0xc9, 0x9e, 0x97, 0x3d, 0x9c, 0x9d, 0xa0, 0xc1, 0xa0, 0xd6, 0x04, 0xe8,
    0x7f, 0xee, 0x2e, 0x0d, 0xef, 0x8b, 0x02, 0x1d, 0x64, 0x3b, 0x41, 0x3d, 0xac, 0x6d, 0x1d, 0x2b,
];

#[test]
fn session_control_actions_round_trip_with_exact_unlock_wire() -> ProtoResult<()> {
    let revision = pb::RecordRevision { value: 42 };
    let unlock = pb::WalletSessionTransitionRequest::default().with_action(
        pb::UnlockWalletSessionRequest::default()
            .with_expected_revision(revision.clone())
            .with_holder_authorization(b"fixture-proof".to_vec())
            .into(),
    );
    let wire = encode_wallet_session_transition_request(&unlock)?;
    assert_eq!(
        crypto_sha2_256::digest(&wire).as_bytes(),
        &UNLOCK_WIRE_SHA256
    );
    assert_eq!(decode_wallet_session_transition_request(&wire)?, unlock);

    for request in [
        pb::WalletSessionTransitionRequest::default().with_action(
            pb::CloseWalletSessionRequest::default()
                .with_expected_revision(revision.clone())
                .into(),
        ),
        pb::WalletSessionTransitionRequest::default().with_action(
            pb::LockWalletSessionRequest::default()
                .with_expected_revision(revision)
                .into(),
        ),
    ] {
        let wire = encode_wallet_session_transition_request(&request)?;
        assert_eq!(decode_wallet_session_transition_request(&wire)?, request);
    }
    Ok(())
}

#[test]
fn session_control_outcome_rejects_unknown_state_and_unbound_challenges() -> ProtoResult<()> {
    use pb::wallet_session_transition_response::Outcome;

    let locked = pb::WalletSessionSnapshot::default()
        .with_state(pb::WalletSessionState::Locked)
        .with_revision(pb::RecordRevision { value: 2 })
        .with_changed_at(pb::UnixTimestamp { seconds: 123 })
        .with_unlock_challenge(vec![2; 32]);
    let response =
        pb::WalletSessionTransitionResponse::default().with_outcome(locked.clone().into());
    let wire = encode_wallet_session_transition_response(&response)?;
    assert_eq!(decode_wallet_session_transition_response(&wire)?, response);
    for invalid in [
        locked
            .clone()
            .with_state(pb::WalletSessionState::Unspecified),
        locked.clone().with_state(pb::WalletSessionState::Active),
        locked.clone().with_state(pb::WalletSessionState::Closed),
        locked.with_unlock_challenge(vec![0; 32]),
    ] {
        let response = pb::WalletSessionTransitionResponse::default().with_outcome(invalid.into());
        assert!(encode_wallet_session_transition_response(&response).is_err());
    }
    let error = pb::WalletSessionTransitionResponse::default()
        .with_outcome(Outcome::Error(pb::WalletSessionErrorReason::Closed.into()));
    let wire = encode_wallet_session_transition_response(&error)?;
    assert_eq!(decode_wallet_session_transition_response(&wire)?, error);
    Ok(())
}
