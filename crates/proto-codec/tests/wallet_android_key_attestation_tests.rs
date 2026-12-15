// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validate generated Wallet scope and exact Android attestation challenge bytes.

use buffa::Message;
use reallyme_crypto_proto::generated::proto::reallyme::crypto::v1::PlatformKeySecurityLevel;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::wallet_android_key_attestation::{
    decode_wallet_android_key_attestation_grant, encode_wallet_android_key_attestation_grant,
    wallet_android_key_attestation_challenge,
};
use reallyme_wallet_proto_codec::{ProtoError, ProtoErrorReason, ProtoResult};

// SHA-256 of the profile domain and the fixture scope encoded by Buf.
const SCOPE_CHALLENGE: [u8; 32] = [
    0xa2, 0x75, 0xb7, 0xb9, 0xa6, 0xf6, 0xdc, 0x3b, 0x94, 0xc0, 0xd5, 0xc3, 0xbb, 0x41, 0x76, 0x93,
    0x3d, 0xe7, 0xca, 0x31, 0xf2, 0xf0, 0x5e, 0x0a, 0x2d, 0x87, 0x32, 0x40, 0x62, 0x37, 0x9a, 0xc5,
];

fn scope() -> pb::WalletAndroidKeyAttestationScopeV1 {
    let session = pb::WalletOpenSessionBinding::default()
        .with_wallet_instance_id("wallet-fixture")
        .with_holder_key_handle_id("holder-fixture")
        .with_attempt_id(vec![0x17; 32])
        .with_lifecycle_revision(pb::RecordRevision { value: 7 })
        .with_installation_generation(vec![0x21; 32])
        .with_authenticated_at(pb::UnixTimestamp { seconds: 100 })
        .with_expires_at(pb::UnixTimestamp { seconds: 150 });
    pb::WalletAndroidKeyAttestationScopeV1::default()
        .with_wallet_provider_id("provider-fixture")
        .with_session(session)
        .with_session_revision(pb::RecordRevision { value: 9 })
        .with_device_spki_sha256(vec![0x39; 32])
        .with_selected_key_handle_id("hardware-key-fixture")
        .with_request_nonce(vec![0x67; 32])
        .with_issued_at(pb::UnixTimestamp { seconds: 105 })
        .with_expires_at(pb::UnixTimestamp { seconds: 130 })
        .with_minimum_security_level(
            PlatformKeySecurityLevel::PLATFORM_KEY_SECURITY_LEVEL_TRUSTED_EXECUTION_ENVIRONMENT,
        )
}

#[test]
fn generated_scope_round_trip_preserves_the_challenge() -> ProtoResult<()> {
    let original = scope();
    let mut bytes = Vec::new();
    original
        .try_encode(&mut bytes)
        .map_err(|_| ProtoError::new(ProtoErrorReason::InvalidDto))?;
    let mut wire = bytes.as_slice();
    let decoded = pb::WalletAndroidKeyAttestationScopeV1::decode(&mut wire)
        .map_err(|_| ProtoError::new(ProtoErrorReason::InvalidDto))?;
    assert_eq!(
        SCOPE_CHALLENGE,
        *wallet_android_key_attestation_challenge(&decoded)?,
    );
    Ok(())
}

#[test]
fn challenge_changes_for_each_substituted_identity_or_request() -> ProtoResult<()> {
    let original = scope();
    let session = original
        .session
        .as_option()
        .ok_or(ProtoError::new(ProtoErrorReason::InvalidDto))?;
    let expected = wallet_android_key_attestation_challenge(&original)?;
    for substituted in [
        original.clone().with_wallet_provider_id("other-provider"),
        original
            .clone()
            .with_session(session.clone().with_wallet_instance_id("other-wallet")),
        original
            .clone()
            .with_session(session.clone().with_holder_key_handle_id("other-holder")),
        original
            .clone()
            .with_session(session.clone().with_installation_generation(vec![4; 32])),
        original
            .clone()
            .with_session(session.clone().with_attempt_id(vec![6; 32])),
        original
            .clone()
            .with_session_revision(pb::RecordRevision { value: 10 }),
        original.clone().with_device_spki_sha256(vec![5; 32]),
        original
            .clone()
            .with_selected_key_handle_id("other-hardware"),
        original.clone().with_request_nonce(vec![8; 32]),
        original
            .clone()
            .with_issued_at(pb::UnixTimestamp { seconds: 106 }),
        original
            .clone()
            .with_expires_at(pb::UnixTimestamp { seconds: 131 }),
        original.with_minimum_security_level(
            PlatformKeySecurityLevel::PLATFORM_KEY_SECURITY_LEVEL_STRONGBOX,
        ),
    ] {
        assert_ne!(
            *expected,
            *wallet_android_key_attestation_challenge(&substituted)?,
        );
    }
    Ok(())
}

#[test]
fn challenge_refuses_missing_or_incompatible_scope() {
    let original = scope();
    let expected = Err(ProtoError::new(ProtoErrorReason::InvalidDto));
    for invalid in [
        pb::WalletAndroidKeyAttestationScopeV1::default(),
        original.clone().with_request_nonce(vec![0; 32]),
        original.clone().with_device_spki_sha256(vec![1; 31]),
        original
            .clone()
            .with_session_revision(pb::RecordRevision { value: 0 }),
        original
            .clone()
            .with_expires_at(pb::UnixTimestamp { seconds: 151 }),
        original
            .clone()
            .with_issued_at(pb::UnixTimestamp { seconds: 99 }),
        original.with_minimum_security_level(
            PlatformKeySecurityLevel::PLATFORM_KEY_SECURITY_LEVEL_SECURE_ENCLAVE,
        ),
    ] {
        assert_eq!(
            wallet_android_key_attestation_challenge(&invalid).map(|challenge| *challenge),
            expected,
        );
    }
}

#[test]
fn protected_grant_round_trips_issued_and_consumed_states() -> ProtoResult<()> {
    let issued = pb::WalletAndroidKeyAttestationGrantV1::default().with_scope(scope());
    let consumed = issued
        .clone()
        .with_consumed_at(pb::UnixTimestamp { seconds: 121 })
        .with_attested_key_spki_sha256(vec![0x52; 32]);
    for grant in [issued.clone(), consumed] {
        let canonical = encode_wallet_android_key_attestation_grant(&grant)?;
        assert_eq!(
            decode_wallet_android_key_attestation_grant(&canonical)?,
            grant
        );
        let mut duplicate_field = canonical;
        duplicate_field.extend_from_slice(&[0x0a, 0x00]);
        assert_eq!(
            decode_wallet_android_key_attestation_grant(&duplicate_field),
            Err(ProtoError::new(ProtoErrorReason::InvalidDto)),
        );
    }
    for grant in [
        issued.clone().with_attested_key_spki_sha256(vec![0x52; 32]),
        issued
            .clone()
            .with_consumed_at(pb::UnixTimestamp { seconds: 121 }),
        issued
            .with_consumed_at(pb::UnixTimestamp { seconds: 130 })
            .with_attested_key_spki_sha256(vec![0x52; 32]),
    ] {
        assert_eq!(
            encode_wallet_android_key_attestation_grant(&grant).err(),
            Some(ProtoError::new(ProtoErrorReason::InvalidDto)),
        );
    }
    Ok(())
}
