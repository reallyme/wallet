// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Canonical public-key comparison for Wallet key storage records.

use codec_multikey::parse_multikey;
use reallyme_ssi_proto::generated::proto::identity::credential::v1::__buffa::oneof::public_key_material::Representation;
use reallyme_ssi_proto::generated::proto::identity::credential::v1 as credential_pb;
use reallyme_ssi_proto::generated::proto::identity::did::v1 as did_pb;
use reallyme_ssi_proto::generated::proto::identity::did::v1::verification_method::PublicKey;
use zeroize::Zeroizing;

const P256_PUBLIC_MULTICODEC: &str = "p256-pub";
// One multibase marker and at most 48 base58btc digits for a 35-byte payload.
const MAX_P256_MULTIKEY_BYTES: usize = 49;

fn credential_public_key_bytes(credential_key: &credential_pb::PublicKeyMaterial) -> Option<&[u8]> {
    match credential_key.representation.as_ref()? {
        Representation::Raw(value) => Some(value.bytes.as_slice()),
        Representation::SubjectPublicKeyInfoDer(value)
        | Representation::JwkJson(value)
        | Representation::CoseKey(value) => Some(value.as_slice()),
        Representation::Multikey(_) => None,
    }
}

pub(super) fn key_material_matches_public_key(
    credential_key: &credential_pb::PublicKeyRef,
    method: Option<&did_pb::VerificationMethod>,
    expected_public_key: &[u8],
) -> bool {
    let Some(credential_material) = credential_key.public_key.as_option() else {
        return false;
    };
    if let Some(PublicKey::PublicKeyMultibase(multikey)) =
        method.and_then(|value| value.public_key.as_ref())
    {
        return p256_multikey_matches(credential_material, multikey, expected_public_key);
    }
    let Some(algorithm) = credential_material.alg.as_known() else {
        return false;
    };
    let Some(credential_bytes) = credential_public_key_bytes(credential_material) else {
        return false;
    };
    public_keys_equal(algorithm, credential_bytes, expected_public_key)
        && credential_key_matches_method_material(Some(credential_key), method)
}

pub(super) fn credential_key_matches_method_material(
    credential_key: Option<&credential_pb::PublicKeyRef>,
    method: Option<&did_pb::VerificationMethod>,
) -> bool {
    let Some(credential_material) = credential_key.and_then(|key| key.public_key.as_option())
    else {
        return false;
    };
    let Some(algorithm) = credential_material.alg.as_known() else {
        return false;
    };
    let Some(credential_bytes) = credential_public_key_bytes(credential_material) else {
        return false;
    };
    let Some(PublicKey::PublicKeyJwk(method_jwk)) =
        method.and_then(|value| value.public_key.as_ref())
    else {
        return false;
    };
    public_keys_equal(
        algorithm,
        credential_bytes,
        method_jwk.public_key.as_slice(),
    )
}

fn p256_multikey_matches(
    credential_key: &credential_pb::PublicKeyMaterial,
    method_multikey: &str,
    expected_public_key: &[u8],
) -> bool {
    if credential_key.alg.as_known() != Some(credential_pb::Algorithm::ALGORITHM_P_256) {
        return false;
    }
    let Some(method_key) = parse_p256_multikey(method_multikey) else {
        return false;
    };
    // Compare the complete compressed P-256 point to the method and the
    // credential key reference.
    let Some(public_key) = canonical_p256_public_key(expected_public_key) else {
        return false;
    };
    if method_key.as_slice() != public_key.as_slice() {
        return false;
    }
    match credential_key.representation.as_ref() {
        Some(Representation::Raw(raw)) => canonical_p256_public_key(raw.bytes.as_slice())
            .is_some_and(|key| key.as_slice() == public_key.as_slice()),
        Some(Representation::Multikey(multikey)) => {
            parse_p256_multikey(multikey).is_some_and(|key| key.as_slice() == public_key.as_slice())
        }
        _ => false,
    }
}

fn parse_p256_multikey(multikey: &str) -> Option<Zeroizing<Vec<u8>>> {
    if multikey.len() > MAX_P256_MULTIKEY_BYTES {
        return None;
    }
    let parsed = parse_multikey(multikey).ok()?;
    let is_p256 = parsed.codec_name() == P256_PUBLIC_MULTICODEC;
    is_p256.then_some(Zeroizing::new(parsed.into_public_key()))
}

fn public_keys_equal(algorithm: credential_pb::Algorithm, left: &[u8], right: &[u8]) -> bool {
    if algorithm != credential_pb::Algorithm::ALGORITHM_P_256 {
        return left == right;
    }
    let Some(left) = canonical_p256_public_key(left) else {
        return false;
    };
    let Some(right) = canonical_p256_public_key(right) else {
        return false;
    };
    left.as_slice() == right.as_slice()
}

#[cfg(any(feature = "native", feature = "wasm"))]
pub(super) fn canonical_p256_public_key(value: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let uncompressed;
    let full_point = match value.len() {
        33 => {
            uncompressed = Zeroizing::new(crypto_p256::decompress_public_key(value).ok()?);
            uncompressed.as_slice()
        }
        65 => value,
        _ => return None,
    };
    crypto_p256::compress_public_key(full_point)
        .ok()
        .map(Zeroizing::new)
}

#[cfg(not(any(feature = "native", feature = "wasm")))]
pub(super) fn canonical_p256_public_key(_value: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    None
}
