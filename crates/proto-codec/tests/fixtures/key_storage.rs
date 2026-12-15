// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Synthetic Wallet record fixtures and golden vector helpers.

use std::collections::BTreeMap;

use buffa::{EnumValue, MessageField};
use openid4vci_proto::generated::proto::reallyme::openid4vci::v1 as openid4vci_pb;
use reallyme_crypto_proto::generated::proto::reallyme::crypto::v1 as crypto_pb;
use reallyme_ssi_proto::generated::proto::identity::credential::v1 as credential_pb;
use reallyme_ssi_proto::generated::proto::identity::did::v1 as did_pb;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;

#[derive(Debug, thiserror::Error)]
pub(super) enum FixtureError {
    #[error("fixture_shape")]
    Shape,
    #[error("fixture_hex")]
    Hex,
    #[error("fixture_contract")]
    Contract,
}

#[allow(clippy::field_reassign_with_default)]
pub(super) fn did_record() -> pb::DidStorageRecord {
    let mut record = pb::DidStorageRecord::default();
    record.record_id = "did-record-1".to_owned().into();
    record.document =
        MessageField::some(did_pb::DidDocument::default().with_id("did:example:holder".to_owned()));
    record.updated_at = timestamp();
    record
}

#[allow(clippy::field_reassign_with_default)]
pub(super) fn portable_record() -> pb::PortableKeyStorageRecord {
    let mut record = pb::PortableKeyStorageRecord::default();
    record.record_id = "portable-key-1".to_owned().into();
    record.did_record_id = "did-record-1".to_owned().into();
    record.verification_method = MessageField::some(verification_method());
    record.credential_subject_key = MessageField::some(subject_key());
    record.purpose = EnumValue::from(crypto_pb::PlatformKeyPurpose::PLATFORM_KEY_PURPOSE_SIGNING);
    record.custody = EnumValue::from(pb::WalletKeyCustody::WALLET_KEY_CUSTODY_WALLET_SOFTWARE);
    record.exportability =
        EnumValue::from(pb::WalletKeyExportability::WALLET_KEY_EXPORTABILITY_PORTABLE);
    record.protection =
        EnumValue::from(pb::WalletKeyProtection::WALLET_KEY_PROTECTION_WRAPPED_IDENTITY_KEY_SET);
    record.credential_formats = vec![EnumValue::from(
        openid4vci_pb::CredentialFormat::CREDENTIAL_FORMAT_DC_SD_JWT,
    )]
    .into();
    record.wrapped_identity_key_set = b"wrapped-key-set-sentinel".to_vec().into();
    record.created_at = timestamp();
    record.wrapping_algorithm = MessageField::some(key_wrap_algorithm());
    record
}

#[allow(clippy::field_reassign_with_default)]
pub(super) fn platform_record() -> pb::HardwareKeyBindingRecord {
    let mut handle = crypto_pb::CryptoPlatformPrivateKeyHandle::default();
    handle.provider =
        EnumValue::from(crypto_pb::PlatformKeyProvider::PLATFORM_KEY_PROVIDER_APPLE_KEYCHAIN);
    handle.purpose = EnumValue::from(crypto_pb::PlatformKeyPurpose::PLATFORM_KEY_PURPOSE_SIGNING);
    handle.algorithm = MessageField::some(signing_algorithm());
    handle.opaque_handle = b"platform-handle-sentinel".to_vec().into();
    handle.public_key = p256_compressed_key().into();
    handle.actual_security_level = EnumValue::from(
        crypto_pb::PlatformKeySecurityLevel::PLATFORM_KEY_SECURITY_LEVEL_SECURE_ENCLAVE,
    );
    handle.requested_security_level = EnumValue::from(
        crypto_pb::PlatformKeySecurityLevel::PLATFORM_KEY_SECURITY_LEVEL_SECURE_ENCLAVE,
    );

    let mut record = pb::HardwareKeyBindingRecord::default();
    record.record_id = "hardware-key-1".to_owned().into();
    record.did_record_id = "did-record-1".to_owned().into();
    record.verification_method = MessageField::some(verification_method());
    record.credential_subject_key = MessageField::some(subject_key());
    record.purpose = EnumValue::from(crypto_pb::PlatformKeyPurpose::PLATFORM_KEY_PURPOSE_SIGNING);
    record.custody = EnumValue::from(pb::WalletKeyCustody::WALLET_KEY_CUSTODY_PLATFORM_HARDWARE);
    record.exportability =
        EnumValue::from(pb::WalletKeyExportability::WALLET_KEY_EXPORTABILITY_NON_EXPORTABLE);
    record.protection =
        EnumValue::from(pb::WalletKeyProtection::WALLET_KEY_PROTECTION_PLATFORM_HARDWARE_BOUND);
    record.credential_formats = vec![EnumValue::from(
        openid4vci_pb::CredentialFormat::CREDENTIAL_FORMAT_DC_SD_JWT,
    )]
    .into();
    record.binding =
        Some(pb::hardware_key_binding_record::Binding::PlatformPrivateKey(Box::new(handle)));
    record.created_at = timestamp();
    record
}

pub(super) fn wscd_record() -> pb::HardwareKeyBindingRecord {
    let mut record = platform_record();
    record.record_id = "wscd-key-1".to_owned().into();
    record.custody = EnumValue::from(pb::WalletKeyCustody::WALLET_KEY_CUSTODY_WSCD);
    record.protection = EnumValue::from(pb::WalletKeyProtection::WALLET_KEY_PROTECTION_WSCD_BOUND);
    record.binding = Some(pb::hardware_key_binding_record::Binding::WscdOpaqueHandle(
        b"wscd-handle-sentinel".to_vec().into(),
    ));
    record
}

pub(super) fn verification_method() -> did_pb::VerificationMethod {
    let mut jwk = crypto_pb::JsonWebKey::default();
    jwk.algorithm = MessageField::some(signing_algorithm());
    jwk.public_key = p256_compressed_key().into();
    jwk.canonical_jcs = br#"{"crv":"P-256","kty":"EC"}"#.to_vec().into();
    did_pb::VerificationMethod {
        id: "did:example:holder#key-1".to_owned().into(),
        r#type: EnumValue::from(
            did_pb::VerificationMethodType::VERIFICATION_METHOD_TYPE_JSON_WEB_KEY,
        ),
        controller: "did:example:holder".to_owned().into(),
        algorithm: MessageField::some(signing_algorithm()),
        public_key: Some(did_pb::verification_method::PublicKey::PublicKeyJwk(
            Box::new(jwk),
        )),
    }
}

pub(super) fn subject_key() -> credential_pb::PublicKeyRef {
    credential_pb::PublicKeyRef {
        reference: MessageField::some(credential_pb::KeyReference {
            kind: Some(
                credential_pb::__buffa::oneof::key_reference::Kind::DidVerificationMethod(
                    "did:example:holder#key-1".to_owned().into(),
                ),
            ),
        }),
        public_key: MessageField::some(credential_pb::PublicKeyMaterial {
            alg: EnumValue::from(credential_pb::Algorithm::ALGORITHM_P_256),
            representation: Some(
                credential_pb::__buffa::oneof::public_key_material::Representation::Raw(
                    Box::new(credential_pb::RawPublicKey {
                        serialization: EnumValue::from(
                            credential_pb::RawPublicKeySerialization::RAW_PUBLIC_KEY_SERIALIZATION_SEC1_COMPRESSED,
                        ),
                        bytes: p256_compressed_key().into(),
                    }),
                ),
            ),
        }),
        assurance: MessageField::some(credential_pb::KeyAssurance {
            kind: Some(credential_pb::__buffa::oneof::key_assurance::Kind::None(
                Box::default(),
            )),
        }),
    }
}

pub(super) fn p256_compressed_key() -> Vec<u8> {
    vec![
        0x03, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4,
        0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8,
        0x98, 0xc2, 0x96,
    ]
}

pub(super) fn p256_uncompressed_key() -> Vec<u8> {
    vec![
        0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4,
        0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8,
        0x98, 0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a,
        0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40,
        0x68, 0x37, 0xbf, 0x51, 0xf5,
    ]
}

pub(super) fn signing_algorithm() -> crypto_pb::CryptoAlgorithmIdentifier {
    crypto_pb::CryptoAlgorithmIdentifier {
        algorithm: Some(
            crypto_pb::__buffa::oneof::crypto_algorithm_identifier::Algorithm::Signature(
                EnumValue::from(
                    crypto_pb::SignatureAlgorithm::SIGNATURE_ALGORITHM_ECDSA_P256_SHA256,
                ),
            ),
        ),
    }
}

fn key_wrap_algorithm() -> crypto_pb::CryptoAlgorithmIdentifier {
    crypto_pb::CryptoAlgorithmIdentifier {
        algorithm: Some(
            crypto_pb::__buffa::oneof::crypto_algorithm_identifier::Algorithm::KeyWrap(
                EnumValue::from(crypto_pb::KeyWrapAlgorithm::KEY_WRAP_ALGORITHM_AES_256_KW),
            ),
        ),
    }
}

fn timestamp() -> MessageField<pb::UnixTimestamp, buffa::Inline<pb::UnixTimestamp>> {
    MessageField::some(pb::UnixTimestamp {
        seconds: 1_700_000_000,
    })
}

pub(super) fn assert_golden<M>(
    message: &M,
    expected_hex: &str,
    encode: fn(&M) -> reallyme_wallet_proto_codec::ProtoResult<zeroize::Zeroizing<Vec<u8>>>,
    decode: fn(&[u8]) -> reallyme_wallet_proto_codec::ProtoResult<M>,
) -> Result<(), FixtureError>
where
    M: PartialEq,
{
    let expected = decode_hex(expected_hex)?;
    let encoded = encode(message).map_err(|_| FixtureError::Contract)?;
    let decoded = decode(&expected).map_err(|_| FixtureError::Contract)?;
    if encoded.as_slice() != expected || decoded != *message {
        return Err(FixtureError::Contract);
    }
    Ok(())
}

pub(super) fn parse_fixture(source: &str) -> Result<BTreeMap<&str, &str>, FixtureError> {
    let mut values = BTreeMap::new();
    for line in source.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once('=').ok_or(FixtureError::Shape)?;
        if key.is_empty() || value.is_empty() || values.insert(key, value).is_some() {
            return Err(FixtureError::Shape);
        }
    }
    Ok(values)
}

pub(super) fn required<'a>(
    fixture: &'a BTreeMap<&str, &str>,
    key: &str,
) -> Result<&'a str, FixtureError> {
    fixture.get(key).copied().ok_or(FixtureError::Shape)
}

fn decode_hex(value: &str) -> Result<Vec<u8>, FixtureError> {
    if !value.len().is_multiple_of(2) {
        return Err(FixtureError::Hex);
    }

    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(value.len() / 2)
        .map_err(|_| FixtureError::Hex)?;
    for pair in value.as_bytes().as_chunks::<2>().0 {
        let text = core::str::from_utf8(pair).map_err(|_| FixtureError::Hex)?;
        bytes.push(u8::from_str_radix(text, 16).map_err(|_| FixtureError::Hex)?);
    }
    Ok(bytes)
}
