// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validation and bounded-codec tests for Wallet-owned DID/key records.

use buffa::{EnumValue, Message, MessageField};
use codec_multikey::encode_multikey;
use crypto_sha2_256::digest;
use openid4vci_proto::generated::proto::reallyme::openid4vci::v1 as openid4vci_pb;
use reallyme_crypto_proto::generated::proto::reallyme::crypto::v1 as crypto_pb;
use reallyme_ssi_proto::generated::proto::identity::credential::v1 as credential_pb;
use reallyme_ssi_proto::generated::proto::identity::did::v1 as did_pb;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::decode::{
    decode_did_storage_record, decode_hardware_key_binding_record,
    decode_portable_key_storage_record,
};
use reallyme_wallet_proto_codec::encode::{
    encode_did_storage_record, encode_hardware_key_binding_record,
    encode_portable_key_storage_record,
};
use reallyme_wallet_proto_codec::portable_did_assertion_key::{
    decode_portable_did_assertion_key_envelope, decode_portable_did_assertion_key_record,
    encode_portable_did_assertion_key_envelope, encode_portable_did_assertion_key_record,
};
use reallyme_wallet_proto_codec::portable_did_assertion_key_import_intent::{
    decode_portable_did_assertion_key_import_intent,
    encode_portable_did_assertion_key_import_intent,
    validate_pending_portable_did_assertion_key_import_intent,
    validate_portable_did_assertion_key_import_intent_for_request,
    MAX_PORTABLE_DID_ASSERTION_KEY_IMPORT_INTENT_BYTES,
};
use reallyme_wallet_proto_codec::{
    validate_hardware_key_binding_record, validate_portable_key_storage_record, ProtoErrorReason,
    ProtoResult,
};
use reallyme_wallet_types::NonEmptyIdentifier;

#[path = "fixtures/key_storage.rs"]
mod key_storage;

use key_storage::{
    assert_golden, did_record, p256_compressed_key, p256_uncompressed_key, parse_fixture,
    platform_record, portable_record, required, signing_algorithm, subject_key,
    verification_method, wscd_record, FixtureError,
};

const FIXTURE_SOURCE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/proto/wallet-key-storage-v1-golden.txt"
));
const FIXTURE_FIELD_COUNT: usize = 5;

#[test]
fn did_and_portable_key_records_round_trip_through_bounded_generated_contracts() -> ProtoResult<()>
{
    let did = did_record();
    let did_bytes = encode_did_storage_record(&did)?;
    assert_eq!(decode_did_storage_record(did_bytes.as_slice())?, did);

    let portable = portable_record();
    let portable_bytes = encode_portable_key_storage_record(&portable)?;
    assert_eq!(
        decode_portable_key_storage_record(portable_bytes.as_slice())?,
        portable
    );
    assert!(!format!("{portable:?}").contains("wrapped-key-set-sentinel"));
    Ok(())
}

#[test]
fn portable_policy_tuple_and_wrapped_material_fail_closed() {
    let mut wrong_custody = portable_record();
    wrong_custody.custody =
        EnumValue::from(pb::WalletKeyCustody::WALLET_KEY_CUSTODY_PLATFORM_HARDWARE);
    assert!(validate_portable_key_storage_record(&wrong_custody).is_err());

    let mut wrong_exportability = portable_record();
    wrong_exportability.exportability =
        EnumValue::from(pb::WalletKeyExportability::WALLET_KEY_EXPORTABILITY_NON_EXPORTABLE);
    assert!(validate_portable_key_storage_record(&wrong_exportability).is_err());

    let mut wrong_protection = portable_record();
    wrong_protection.protection =
        EnumValue::from(pb::WalletKeyProtection::WALLET_KEY_PROTECTION_PLATFORM_HARDWARE_BOUND);
    assert!(validate_portable_key_storage_record(&wrong_protection).is_err());

    let mut missing_wrapped_material = portable_record();
    missing_wrapped_material.wrapped_identity_key_set.clear();
    assert!(validate_portable_key_storage_record(&missing_wrapped_material).is_err());

    let mut wrong_wrapping_algorithm = portable_record();
    wrong_wrapping_algorithm.wrapping_algorithm = MessageField::some(signing_algorithm());
    assert!(validate_portable_key_storage_record(&wrong_wrapping_algorithm).is_err());

    let mut duplicated_format = portable_record();
    duplicated_format.credential_formats.push(EnumValue::from(
        openid4vci_pb::CredentialFormat::CREDENTIAL_FORMAT_DC_SD_JWT,
    ));
    assert!(validate_portable_key_storage_record(&duplicated_format).is_err());

    let mut mismatched_algorithm = portable_record();
    if let Some(key) = mismatched_algorithm
        .credential_subject_key
        .as_option_mut()
        .and_then(|key| key.public_key.as_option_mut())
    {
        key.alg = EnumValue::from(credential_pb::Algorithm::ALGORITHM_ED25519);
    }
    assert!(validate_portable_key_storage_record(&mismatched_algorithm).is_err());

    let mut mismatched_raw_serialization = portable_record();
    if let Some(credential_pb::__buffa::oneof::public_key_material::Representation::Raw(raw)) =
        mismatched_raw_serialization
            .credential_subject_key
            .as_option_mut()
            .and_then(|key| key.public_key.as_option_mut())
            .and_then(|key| key.representation.as_mut())
    {
        raw.serialization = EnumValue::from(
            credential_pb::RawPublicKeySerialization::RAW_PUBLIC_KEY_SERIALIZATION_FIXED_WIDTH,
        );
    }
    assert!(validate_portable_key_storage_record(&mismatched_raw_serialization).is_err());

    let mut mismatched_public_key = portable_record();
    if let Some(did_pb::verification_method::PublicKey::PublicKeyJwk(jwk)) = mismatched_public_key
        .verification_method
        .as_option_mut()
        .and_then(|method| method.public_key.as_mut())
    {
        jwk.public_key[0] = 0x02;
    }
    assert!(validate_portable_key_storage_record(&mismatched_public_key).is_err());

    let mut oversized_timestamp = portable_record();
    oversized_timestamp.created_at = MessageField::some(pb::UnixTimestamp { seconds: i64::MAX });
    assert!(validate_portable_key_storage_record(&oversized_timestamp).is_err());
}

#[test]
fn platform_and_wscd_bindings_are_non_exportable_and_hardware_bound() -> ProtoResult<()> {
    let platform = platform_record();
    let platform_bytes = encode_hardware_key_binding_record(&platform)?;
    assert_eq!(
        decode_hardware_key_binding_record(platform_bytes.as_slice())?,
        platform
    );

    let wscd = wscd_record();
    let wscd_bytes = encode_hardware_key_binding_record(&wscd)?;
    assert_eq!(
        decode_hardware_key_binding_record(wscd_bytes.as_slice())?,
        wscd
    );
    assert!(!format!("{wscd:?}").contains("wscd-handle-sentinel"));

    let mut software_claim = platform_record();
    if let Some(pb::hardware_key_binding_record::Binding::PlatformPrivateKey(handle)) =
        software_claim.binding.as_mut()
    {
        handle.actual_security_level = EnumValue::from(
            crypto_pb::PlatformKeySecurityLevel::PLATFORM_KEY_SECURITY_LEVEL_SOFTWARE,
        );
    }
    assert!(validate_hardware_key_binding_record(&software_claim).is_err());

    let mut exportable_hardware = platform_record();
    exportable_hardware.exportability =
        EnumValue::from(pb::WalletKeyExportability::WALLET_KEY_EXPORTABILITY_PORTABLE);
    assert!(validate_hardware_key_binding_record(&exportable_hardware).is_err());

    let mut mismatched_public_key = platform_record();
    if let Some(pb::hardware_key_binding_record::Binding::PlatformPrivateKey(handle)) =
        mismatched_public_key.binding.as_mut()
    {
        handle.public_key = vec![0x03; 33].into();
    }
    assert!(validate_hardware_key_binding_record(&mismatched_public_key).is_err());

    let mut mismatched_wscd_public_key = wscd_record();
    if let Some(did_pb::verification_method::PublicKey::PublicKeyJwk(jwk)) =
        mismatched_wscd_public_key
            .verification_method
            .as_option_mut()
            .and_then(|method| method.public_key.as_mut())
    {
        jwk.public_key[0] = 0x02;
    }
    assert!(validate_hardware_key_binding_record(&mismatched_wscd_public_key).is_err());

    let mut mismatched_handle_algorithm = platform_record();
    if let Some(pb::hardware_key_binding_record::Binding::PlatformPrivateKey(handle)) =
        mismatched_handle_algorithm.binding.as_mut()
    {
        handle.algorithm = MessageField::some(crypto_pb::CryptoAlgorithmIdentifier {
            algorithm: Some(
                crypto_pb::__buffa::oneof::crypto_algorithm_identifier::Algorithm::Signature(
                    EnumValue::from(crypto_pb::SignatureAlgorithm::SIGNATURE_ALGORITHM_ED25519),
                ),
            ),
        });
    }
    assert!(validate_hardware_key_binding_record(&mismatched_handle_algorithm).is_err());
    Ok(())
}

#[test]
fn key_storage_golden_vectors_match_canonical_protobuf() -> Result<(), FixtureError> {
    let fixture = parse_fixture(FIXTURE_SOURCE)?;
    if fixture.len() != FIXTURE_FIELD_COUNT
        || fixture.get("schema_version") != Some(&"1")
        || fixture.get("protobuf_package") != Some(&"reallyme.wallet.v1")
    {
        return Err(FixtureError::Contract);
    }

    assert_golden(
        &did_record(),
        required(&fixture, "did_storage_record")?,
        encode_did_storage_record,
        decode_did_storage_record,
    )?;
    assert_golden(
        &portable_record(),
        required(&fixture, "portable_key_storage_record")?,
        encode_portable_key_storage_record,
        decode_portable_key_storage_record,
    )?;
    assert_golden(
        &platform_record(),
        required(&fixture, "hardware_key_binding_record")?,
        encode_hardware_key_binding_record,
        decode_hardware_key_binding_record,
    )?;
    Ok(())
}

#[test]
fn hardware_binding_accepts_equivalent_p256_sec1_encodings() {
    let mut record = platform_record();
    if let Some(pb::hardware_key_binding_record::Binding::PlatformPrivateKey(handle)) =
        record.binding.as_mut()
    {
        handle.public_key = p256_uncompressed_key().into();
    }

    assert!(validate_hardware_key_binding_record(&record).is_ok());
}

#[test]
fn platform_hardware_binding_round_trips_a_p256_multikey_method() -> Result<(), FixtureError> {
    use credential_pb::__buffa::oneof::public_key_material::Representation;

    let multikey = fixture_multikey("p256-pub", &p256_compressed_key())?;
    let method = multikey_method(&multikey);
    let mut record = platform_record();
    record.verification_method = MessageField::some(method.clone());
    platform_handle(&mut record)?.public_key = p256_uncompressed_key().into();
    assert_platform_record_round_trip(&record)?;

    // A credential public-key reference can use the same generated Multikey
    // representation as the DID method.
    credential_material(&mut record)?.representation =
        Some(Representation::Multikey(multikey.into()));
    assert_platform_record_round_trip(&record)?;

    let mut portable = portable_record();
    portable.verification_method = MessageField::some(method.clone());
    assert_eq!(
        validate_portable_key_storage_record(&portable)
            .err()
            .map(|error| error.reason),
        Some(ProtoErrorReason::InvalidDto)
    );
    let mut wscd = wscd_record();
    wscd.verification_method = MessageField::some(method);
    assert_invalid_platform_record(&wscd);
    Ok(())
}

#[test]
fn platform_hardware_binding_rejects_invalid_or_substituted_multikeys() -> Result<(), FixtureError>
{
    use credential_pb::__buffa::oneof::public_key_material::Representation;

    let point = p256_compressed_key();
    // The other compressed P-256 point with the same x-coordinate is also
    // valid. Comparing x alone would accept the substitution.
    let mut opposite_point = point.clone();
    opposite_point[0] = 0x02;
    let multikey = fixture_multikey("p256-pub", &point)?;
    let opposite_multikey = fixture_multikey("p256-pub", &opposite_point)?;
    let mut off_curve = [0xff; 33];
    off_curve[0] = 0x02;
    let invalid_methods = [
        fixture_multikey("secp256k1-pub", &point)?,
        fixture_multikey("p256-pub", &off_curve)?,
        "z0".to_owned(),
        "z".repeat(50),
        opposite_multikey.clone(),
    ];
    for invalid_method in invalid_methods {
        let mut record = platform_record();
        record.verification_method = MessageField::some(multikey_method(&invalid_method));
        assert_invalid_platform_record(&record);
    }

    let mut record = platform_record();
    record.verification_method = MessageField::some(multikey_method(&multikey));
    platform_handle(&mut record)?.public_key = opposite_point.into();
    assert_invalid_platform_record(&record);

    platform_handle(&mut record)?.public_key = point.into();
    credential_material(&mut record)?.representation =
        Some(Representation::Multikey(opposite_multikey.into()));
    assert_invalid_platform_record(&record);
    Ok(())
}

#[test]
fn portable_did_assertion_key_envelope_replays_only_its_canonical_binding() -> ProtoResult<()> {
    let binding = portable_did_binding();
    let mut checked_padding = false;
    for len in (1..=16).chain([4_096]) {
        // This exercises Wallet framing. SSI validates the protected payload before wrapping.
        let envelope = pb::PortableDidAssertionKeyEnvelopeV1::default()
            .with_binding(binding.clone())
            .with_ssi_key_set_export(vec![0xa7; len]);
        let wrapped_input = encode_portable_did_assertion_key_envelope(envelope.clone())?;
        assert!(wrapped_input.len().is_multiple_of(8));
        let decoded = decode_portable_did_assertion_key_envelope(&wrapped_input, &binding)?;
        assert_eq!(decoded, envelope);
        let encoded = pb::PortableDidAssertionKeyEnvelopeV1::decode_from_slice(&wrapped_input)?;
        let pad = encoded.key_wrap_padding.len();
        if pad != 0 {
            let alternate = encoded.with_key_wrap_padding(vec![1; pad]);
            assert_eq!(
                decode_portable_did_assertion_key_envelope(&alternate.encode_to_vec(), &binding)
                    .err()
                    .map(|error| error.reason),
                Some(ProtoErrorReason::InvalidDto)
            );
            checked_padding = true;
        }

        let mut other_wallet = binding.clone();
        other_wallet.wallet_instance_id = "wallet-instance-2".into();
        assert_eq!(
            decode_portable_did_assertion_key_envelope(&wrapped_input, &other_wallet)
                .err()
                .map(|error| error.reason),
            Some(ProtoErrorReason::InvalidDto)
        );
        let mut other_kek_epoch = binding.clone();
        other_kek_epoch.wrapping_key_epoch = 2;
        assert_eq!(
            decode_portable_did_assertion_key_envelope(&wrapped_input, &other_kek_epoch)
                .err()
                .map(|error| error.reason),
            Some(ProtoErrorReason::InvalidDto)
        );
        let mut other_head = binding.clone();
        other_head.admitted_did_head_sha256 = vec![0x62; 32].into();
        assert_eq!(
            decode_portable_did_assertion_key_envelope(&wrapped_input, &other_head)
                .err()
                .map(|error| error.reason),
            Some(ProtoErrorReason::InvalidDto)
        );
    }
    assert!(checked_padding);
    let envelope = pb::PortableDidAssertionKeyEnvelopeV1::default()
        .with_binding(binding.clone())
        .with_ssi_key_set_export(vec![0xa7; 6]);
    let canonical = encode_portable_did_assertion_key_envelope(envelope)?;
    let mut extended = canonical.clone();
    // Both extra fields preserve alignment. An unknown field is rejected at decode;
    // a duplicate known field is rejected because its transcript is noncanonical.
    extended.extend_from_slice(&[0x22, 6, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        decode_portable_did_assertion_key_envelope(&extended, &binding)
            .err()
            .map(|error| error.reason),
        Some(ProtoErrorReason::UnknownFieldLimitExceeded)
    );
    let mut duplicate = canonical;
    duplicate.extend_from_slice(&[0x12, 6, 0xa7, 0xa7, 0xa7, 0xa7, 0xa7, 0xa7]);
    assert_eq!(
        decode_portable_did_assertion_key_envelope(&duplicate, &binding)
            .err()
            .map(|error| error.reason),
        Some(ProtoErrorReason::InvalidDto)
    );
    assert_eq!(
        decode_portable_did_assertion_key_envelope(&[0; 16_392], &binding)
            .err()
            .map(|error| error.reason),
        Some(ProtoErrorReason::MessageTooLarge)
    );
    Ok(())
}

#[test]
fn portable_did_assertion_key_rejects_invalid_framing_and_admission_shape() {
    let binding = portable_did_binding();
    let envelope = pb::PortableDidAssertionKeyEnvelopeV1::default()
        .with_binding(binding.clone())
        .with_ssi_key_set_export(vec![0x91; 16]);
    let mut wrong_controller = binding.clone();
    wrong_controller.verification_method_id = "did:me:me1someoneelse#assertion".into();
    let mut invalid_point = binding.clone();
    invalid_point.p256_public_key_sec1_compressed = vec![0xff; 33].into();
    let mut no_kek = binding;
    no_kek.wrapping_key_reference = vec![0; 32].into();
    for invalid in [
        envelope.clone().with_binding(wrong_controller),
        envelope.clone().with_binding(invalid_point),
        envelope.clone().with_binding(no_kek),
        envelope.clone().with_ssi_key_set_export(vec![0xa7; 4_097]),
        envelope.with_key_wrap_padding(vec![0; 8]),
    ] {
        assert_eq!(
            encode_portable_did_assertion_key_envelope(invalid)
                .err()
                .map(|error| error.reason),
            Some(ProtoErrorReason::InvalidDto)
        );
    }
}

#[test]
fn portable_did_assertion_record_matches_the_admitted_multikey() -> Result<(), FixtureError> {
    let binding = portable_did_binding();
    let record = portable_did_record_for_binding(&binding)?;
    let mut method = record
        .verification_method
        .as_option()
        .cloned()
        .ok_or(FixtureError::Shape)?;
    let wire = encode_portable_did_assertion_key_record(&record, &binding)
        .map_err(|_| FixtureError::Contract)?;
    assert_eq!(
        decode_portable_did_assertion_key_record(&wire, &binding)
            .map_err(|_| FixtureError::Contract)?,
        record
    );
    assert_eq!(
        encode_portable_key_storage_record(&record)
            .err()
            .map(|error| error.reason),
        Some(ProtoErrorReason::InvalidDto)
    );
    assert_eq!(
        decode_portable_key_storage_record(&wire)
            .err()
            .map(|error| error.reason),
        Some(ProtoErrorReason::InvalidDto)
    );

    method.controller = "did:me:me1someoneelse".into();
    for invalid in [
        record.clone().with_verification_method(method),
        record.with_record_id("substituted-key-record"),
    ] {
        assert_eq!(
            decode_portable_did_assertion_key_record(&invalid.encode_to_vec(), &binding)
                .err()
                .map(|error| error.reason),
            Some(ProtoErrorReason::InvalidDto)
        );
    }
    Ok(())
}

const CUSTODY_INTENT_REFERENCE: [u8; 32] = [0x45; 32];
const CUSTODY_PRINCIPAL_SCOPE: [u8; 32] = [0x46; 32];
const CORE_CID: &str = "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";

#[test]
fn custody_intent_round_trips_pending_and_terminal_under_the_same_binding(
) -> Result<(), FixtureError> {
    use pb::portable_did_assertion_key_import_intent_v1::State;

    let pending = custody_intent()?;
    let request = custody_intent_request();
    let wallet =
        NonEmptyIdentifier::try_from("wallet-instance-1").map_err(|_| FixtureError::Contract)?;
    validate_pending_portable_did_assertion_key_import_intent(&pending)
        .map_err(|_| FixtureError::Contract)?;
    let committed = pending
        .clone()
        .with_state(custody_commit_receipt(41).into());
    for intent in [&pending, &committed] {
        let bytes = encode_portable_did_assertion_key_import_intent(intent)
            .map_err(|_| FixtureError::Contract)?;
        let decoded = decode_portable_did_assertion_key_import_intent(&bytes)
            .map_err(|_| FixtureError::Contract)?;
        assert_eq!(&decoded, intent);
        validate_portable_did_assertion_key_import_intent_for_request(
            &decoded,
            &wallet,
            &CUSTODY_PRINCIPAL_SCOPE,
            &request,
        )
        .map_err(|_| FixtureError::Contract)?;
    }
    let Some(State::CommittedReceipt(receipt)) = committed.state.as_ref() else {
        return Err(FixtureError::Shape);
    };
    assert_eq!(
        receipt.revision.as_option().map(|revision| revision.value),
        Some(41)
    );
    assert_eq!(
        validate_pending_portable_did_assertion_key_import_intent(&committed)
            .err()
            .map(|error| error.reason),
        Some(ProtoErrorReason::InvalidDto)
    );
    Ok(())
}

#[test]
fn custody_intent_rejects_substituted_binding_candidate_and_receipt() -> Result<(), FixtureError> {
    let pending = custody_intent()?;
    let binding = pending.binding.as_option().ok_or(FixtureError::Shape)?;
    let other_binding = binding.clone().with_wallet_instance_id("wallet-instance-2");
    let other_candidate = portable_did_record_for_binding(&other_binding)?;
    for invalid in [
        pending.clone().with_state(other_candidate.into()),
        pending.clone().with_state(custody_commit_receipt(0).into()),
        pending.clone().with_state(
            custody_commit_receipt(41)
                .with_key_record_id("other-key")
                .into(),
        ),
        pending
            .clone()
            .with_did_revision(pb::RecordRevision { value: 0 }),
        pending.clone().with_principal_scope_sha256(vec![0; 32]),
        pending.clone().with_request_digest(vec![0x47; 31]),
        pending.clone().with_idempotency_key(vec![0x48; 33]),
        pending.with_custody_intent_reference(vec![0; 32]),
    ] {
        assert_eq!(
            encode_portable_did_assertion_key_import_intent(&invalid)
                .err()
                .map(|error| error.reason),
            Some(ProtoErrorReason::InvalidDto)
        );
    }
    Ok(())
}

#[test]
fn custody_intent_lookup_requires_the_exact_wallet_principal_and_request(
) -> Result<(), FixtureError> {
    let intent = custody_intent()?;
    let scope = CUSTODY_PRINCIPAL_SCOPE;
    let request = custody_intent_request();
    let wallet =
        NonEmptyIdentifier::try_from("wallet-instance-1").map_err(|_| FixtureError::Contract)?;
    let other_wallet =
        NonEmptyIdentifier::try_from("wallet-instance-2").map_err(|_| FixtureError::Contract)?;
    for (lookup_wallet, lookup_scope) in [(&other_wallet, &scope), (&wallet, &[0x47; 32])] {
        assert_eq!(
            validate_portable_did_assertion_key_import_intent_for_request(
                &intent,
                lookup_wallet,
                lookup_scope,
                &request,
            )
            .err()
            .map(|error| error.reason),
            Some(ProtoErrorReason::InvalidDto)
        );
    }
    for wrong in [
        request
            .clone()
            .with_custody_intent_reference(vec![0x46; 32]),
        request.clone().with_expected_current_core("bafyother"),
        request
            .clone()
            .with_verification_method_id("did:me:me1holder#other"),
        request
            .with_did("did:me:me1other")
            .with_verification_method_id("did:me:me1other#assertion"),
    ] {
        assert_eq!(
            validate_portable_did_assertion_key_import_intent_for_request(
                &intent, &wallet, &scope, &wrong
            )
            .err()
            .map(|error| error.reason),
            Some(ProtoErrorReason::InvalidDto)
        );
    }
    Ok(())
}

#[test]
fn custody_intent_rejects_unbounded_and_noncanonical_protected_bytes() -> Result<(), FixtureError> {
    let oversized = vec![0; MAX_PORTABLE_DID_ASSERTION_KEY_IMPORT_INTENT_BYTES + 1];
    assert_eq!(
        decode_portable_did_assertion_key_import_intent(&oversized)
            .err()
            .map(|error| error.reason),
        Some(ProtoErrorReason::MessageTooLarge)
    );
    let intent = custody_intent()?;
    let mut wire = encode_portable_did_assertion_key_import_intent(&intent)
        .map_err(|_| FixtureError::Contract)?;
    wire.extend_from_slice(&[0x50, 1]);
    assert_eq!(
        decode_portable_did_assertion_key_import_intent(&wire)
            .err()
            .map(|error| error.reason),
        Some(ProtoErrorReason::UnknownFieldLimitExceeded)
    );
    let mut wire = encode_portable_did_assertion_key_import_intent(&intent)
        .map_err(|_| FixtureError::Contract)?;
    // A repeated reference field is rejected even when the duplicate is identical.
    wire.extend_from_slice(&[0x0a, 32]);
    wire.extend_from_slice(&CUSTODY_INTENT_REFERENCE);
    assert_eq!(
        decode_portable_did_assertion_key_import_intent(&wire)
            .err()
            .map(|error| error.reason),
        Some(ProtoErrorReason::InvalidDto)
    );
    Ok(())
}

fn custody_intent() -> Result<pb::PortableDidAssertionKeyImportIntentV1, FixtureError> {
    let binding = portable_did_binding()
        .with_admitted_did_head_sha256(digest(CORE_CID.as_bytes()).as_bytes().to_vec());
    let candidate = portable_did_record_for_binding(&binding)?;
    Ok(pb::PortableDidAssertionKeyImportIntentV1::default()
        .with_custody_intent_reference(CUSTODY_INTENT_REFERENCE.to_vec())
        .with_binding(binding)
        .with_principal_scope_sha256(CUSTODY_PRINCIPAL_SCOPE.to_vec())
        .with_request_digest(vec![0x47; 32])
        .with_idempotency_key(vec![0x48; 32])
        .with_did_revision(pb::RecordRevision { value: 17 })
        .with_lifecycle_revision(pb::RecordRevision { value: 18 })
        .with_state(candidate.into()))
}

fn custody_intent_request() -> pb::PortableDidAssertionKeyImportRequest {
    pb::PortableDidAssertionKeyImportRequest::default()
        .with_did("did:me:me1holder")
        .with_verification_method_id("did:me:me1holder#assertion")
        .with_expected_current_core(CORE_CID)
        .with_custody_intent_reference(CUSTODY_INTENT_REFERENCE.to_vec())
}

fn custody_commit_receipt(revision: u64) -> pb::PortableDidAssertionKeyImportReceipt {
    pb::PortableDidAssertionKeyImportReceipt::default()
        .with_key_record_id("portable-key-1")
        .with_revision(pb::RecordRevision { value: revision })
}

fn portable_did_record_for_binding(
    binding: &pb::PortableDidAssertionKeyBindingV1,
) -> Result<pb::PortableKeyStorageRecord, FixtureError> {
    let multikey = fixture_multikey("p256-pub", &p256_compressed_key())?;
    let mut method = multikey_method(&multikey);
    method.id = binding.verification_method_id.as_str().into();
    method.controller = binding.did.as_str().into();
    let mut key = subject_key();
    key.reference = MessageField::some(credential_pb::KeyReference {
        kind: Some(
            credential_pb::__buffa::oneof::key_reference::Kind::DidVerificationMethod(
                binding.verification_method_id.as_str().to_owned().into(),
            ),
        ),
    });
    Ok(portable_record()
        .with_verification_method(method)
        .with_credential_subject_key(key)
        .with_did_assertion_binding(binding.clone()))
}

fn portable_did_binding() -> pb::PortableDidAssertionKeyBindingV1 {
    pb::PortableDidAssertionKeyBindingV1::default()
        .with_wallet_instance_id("wallet-instance-1")
        .with_key_record_id("portable-key-1")
        .with_did_record_id("did-record-1")
        .with_did("did:me:me1holder")
        .with_verification_method_id("did:me:me1holder#assertion")
        .with_admitted_did_head_sha256(vec![0x61; 32])
        .with_p256_public_key_sec1_compressed(p256_compressed_key())
        .with_credential_format(openid4vci_pb::CredentialFormat::CREDENTIAL_FORMAT_DC_SD_JWT)
        .with_wrapping_key_reference(vec![0xb4; 32])
        .with_wrapping_key_epoch(1)
}

fn fixture_multikey(codec: &str, public_key: &[u8]) -> Result<String, FixtureError> {
    encode_multikey(codec, public_key).map_err(|_| FixtureError::Contract)
}

fn multikey_method(value: &str) -> did_pb::VerificationMethod {
    let mut method = verification_method();
    method.r#type = did_pb::VerificationMethodType::VERIFICATION_METHOD_TYPE_MULTIKEY.into();
    method.public_key = Some(did_pb::verification_method::PublicKey::PublicKeyMultibase(
        value.into(),
    ));
    method
}

fn platform_handle(
    record: &mut pb::HardwareKeyBindingRecord,
) -> Result<&mut crypto_pb::CryptoPlatformPrivateKeyHandle, FixtureError> {
    match record.binding.as_mut() {
        Some(pb::hardware_key_binding_record::Binding::PlatformPrivateKey(handle)) => Ok(handle),
        _ => Err(FixtureError::Contract),
    }
}

fn credential_material(
    record: &mut pb::HardwareKeyBindingRecord,
) -> Result<&mut credential_pb::PublicKeyMaterial, FixtureError> {
    record
        .credential_subject_key
        .as_option_mut()
        .and_then(|key| key.public_key.as_option_mut())
        .ok_or(FixtureError::Contract)
}

fn assert_platform_record_round_trip(
    record: &pb::HardwareKeyBindingRecord,
) -> Result<(), FixtureError> {
    let bytes = encode_hardware_key_binding_record(record).map_err(|_| FixtureError::Contract)?;
    let decoded = decode_hardware_key_binding_record(&bytes).map_err(|_| FixtureError::Contract)?;
    assert_eq!(&decoded, record);
    Ok(())
}

fn assert_invalid_platform_record(record: &pb::HardwareKeyBindingRecord) {
    for error in [
        encode_hardware_key_binding_record(record).err(),
        decode_hardware_key_binding_record(&record.encode_to_vec()).err(),
    ] {
        assert_eq!(
            error.map(|error| error.reason),
            Some(ProtoErrorReason::InvalidDto)
        );
    }
}
