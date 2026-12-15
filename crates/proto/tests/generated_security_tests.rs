// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Security regression tests for the native guarded protobuf profile.

#![cfg(feature = "generated")]

use buffa::Message;
use openid4vci_proto::generated::proto::reallyme::openid4vci::v1 as openid4vci_pb;
use reallyme_openid4vp_proto::generated::proto::reallyme::openid4vp::v1 as openid4vp_pb;
use reallyme_ssi_proto::generated::guarded_common as common_pb;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1::{
    hardware_key_binding_record, wallet_operation_request, BeginOperationProviderRequest,
    ConsentDerivationInput, CredentialRecord, EncryptedRecord, EncryptedRecordHeader,
    OpenId4VciIssuanceCommit, OpenId4VciIssuanceSnapshot, OpenId4VciNotificationOutboxEntry,
    OpenId4VpPresentationSnapshot, PutCredentialRecordRequest, WalletErrorEnvelope,
    WalletOperationRequest, WalletProviderRequest,
};
use zeroize::ZeroizeOnDrop;

const SECRET_IDENTIFIER: &str = "wallet-secret-identifier-7e5f";
const SECRET_BYTES: &[u8] = b"wallet-secret-payload-4d2a";
const NESTED_PROTOCOL_SECRET: &str = "nested-protocol-secret-b8a3";
const ERROR_CORRELATION_VALUE: &str = "error-correlation-private-b5d1";

fn sensitive_encrypted_record() -> EncryptedRecord {
    let mut header = EncryptedRecordHeader::default();
    header.key_handle_id = "key-handle-private-reference".to_owned().into();

    let mut encrypted = EncryptedRecord::default();
    encrypted.header = header.into();
    encrypted.nonce = SECRET_BYTES.to_vec().into();
    encrypted.aad = SECRET_BYTES.to_vec().into();
    encrypted.ciphertext = SECRET_BYTES.to_vec().into();
    encrypted
}

fn sensitive_record() -> CredentialRecord {
    let mut record = CredentialRecord::default();
    record.id = SECRET_IDENTIFIER.to_owned().into();
    record.issuer_id = "issuer-private-reference".to_owned().into();
    record.encrypted_payload = sensitive_encrypted_record().into();
    record
}

#[test]
// Native cleanup owners use explicit construction when fields are populated.
#[allow(clippy::field_reassign_with_default)]
fn owned_debug_redacts_direct_and_transitive_sensitive_material() {
    let record = sensitive_record();
    let put = PutCredentialRecordRequest {
        record: record.clone().into(),
    };
    let mut request = WalletOperationRequest::default();
    request.operation = Some(wallet_operation_request::Operation::PutCredentialRecord(
        Box::new(put),
    ));

    let mut begin = BeginOperationProviderRequest::default();
    begin.idempotency_key = SECRET_BYTES.to_vec().into();
    begin.request_digest = SECRET_BYTES.to_vec().into();
    let mut provider_request = WalletProviderRequest::default();
    provider_request.request = begin.into();

    for rendered in [
        format!("{record:?}"),
        format!("{request:?}"),
        format!("{provider_request:?}"),
    ] {
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains(SECRET_IDENTIFIER));
        assert!(!rendered.contains("wallet-secret-payload"));
    }
}

#[test]
fn sensitive_clear_zeroizes_declared_buffers_before_reuse() {
    let mut encrypted = sensitive_encrypted_record();

    Message::clear(&mut encrypted);

    assert!(encrypted.nonce.is_empty());
    assert!(encrypted.aad.is_empty());
    assert!(encrypted.ciphertext.is_empty());
    assert!(!encrypted.header.is_set());
}

#[test]
fn sensitive_messages_advertise_zeroize_on_drop() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
    assert_zeroize_on_drop::<pb::ExportCredentialRequest>();
    assert_zeroize_on_drop::<pb::ExportedCredential>();
    assert_zeroize_on_drop::<pb::ExportCredentialResponse>();
    assert_zeroize_on_drop::<pb::ImportCredentialRequest>();
    assert_zeroize_on_drop::<pb::NativeCredentialImport>();
    assert_zeroize_on_drop::<pb::CredentialImportVerificationContext>();
    assert_zeroize_on_drop::<pb::CredentialImportReceipt>();
    assert_zeroize_on_drop::<EncryptedRecord>();
    assert_zeroize_on_drop::<CredentialRecord>();
    assert_zeroize_on_drop::<ConsentDerivationInput>();
    assert_zeroize_on_drop::<WalletOperationRequest>();
    assert_zeroize_on_drop::<WalletProviderRequest>();
    assert_zeroize_on_drop::<OpenId4VciIssuanceSnapshot>();
    assert_zeroize_on_drop::<OpenId4VciNotificationOutboxEntry>();
    assert_zeroize_on_drop::<OpenId4VciIssuanceCommit>();
    assert_zeroize_on_drop::<OpenId4VpPresentationSnapshot>();
    assert_zeroize_on_drop::<WalletErrorEnvelope>();
    assert_zeroize_on_drop::<hardware_key_binding_record::Binding>();
}

#[test]
// The private envelope owns and clears its imported guarded stack error.
#[allow(clippy::field_reassign_with_default)]
fn wallet_error_envelope_debug_redacts_nested_correlation_value() {
    let stack = common_pb::IdentityStackError {
        correlation_id: ERROR_CORRELATION_VALUE.to_owned().into(),
        ..Default::default()
    };

    let mut envelope = WalletErrorEnvelope::default();
    envelope.stack = stack.into();

    let rendered = format!("{envelope:?}");
    assert!(rendered.contains("WalletErrorEnvelope"));
    assert!(rendered.contains("[REDACTED]"));
    assert!(!rendered.contains(ERROR_CORRELATION_VALUE));
}

#[test]
fn imported_protocol_owners_remain_redacted_by_wallet_snapshot_wrappers() {
    let mut offer = openid4vci_pb::CredentialOffer::default();
    offer.credential_issuer = NESTED_PROTOCOL_SECRET.to_owned().into();
    let mut issuance = OpenId4VciIssuanceSnapshot::default();
    issuance.credential_offer = offer.into();

    let mut authorization_request = openid4vp_pb::AuthorizationRequest::default();
    authorization_request.nonce = NESTED_PROTOCOL_SECRET.to_owned().into();
    let mut presentation = OpenId4VpPresentationSnapshot::default();
    presentation.authorization_request = authorization_request.into();

    for rendered in [format!("{issuance:?}"), format!("{presentation:?}")] {
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains(NESTED_PROTOCOL_SECRET));
    }
}

#[test]
fn hardened_deserializer_preserves_owned_protojson_round_trip() -> Result<(), serde_json::Error> {
    let encrypted = sensitive_encrypted_record();
    let json = serde_json::to_string(&encrypted)?;
    let decoded: EncryptedRecord = serde_json::from_str(&json)?;

    assert_eq!(decoded, encrypted);
    Ok(())
}

#[test]
fn generated_contract_has_no_borrowed_or_owned_view_surface() {
    const GENERATED_MODULE: &str = include_str!("../src/generated/buffa/reallyme.wallet.v1.mod.rs");

    assert!(!GENERATED_MODULE.contains("__view"));
    assert!(!GENERATED_MODULE.contains("OwnedView"));
}

#[test]
fn fragmented_guarded_fields_clone_and_clear_independently() -> Result<(), buffa::DecodeError> {
    use buffa::{bytes::Buf, DecodeOptions};

    let wire = b"\x12\x08nnnnnnnn";
    for boundary in 0..=wire.len() {
        let (left, right) = wire
            .split_at_checked(boundary)
            .ok_or(buffa::DecodeError::UnexpectedEof)?;
        let mut fragments = left.chain(right);
        let mut record = DecodeOptions::new()
            .with_max_message_size(32)
            .with_recursion_limit(4)
            .reject_unknown_fields()
            .decode::<EncryptedRecord>(&mut fragments)?;
        let clone = record.clone();
        assert_eq!(record.nonce.as_slice(), b"nnnnnnnn");
        Message::clear(&mut record);
        assert!(record.nonce.is_empty());
        assert_eq!(clone.nonce.as_slice(), b"nnnnnnnn");
    }
    Ok(())
}

#[test]
fn fragmented_late_failures_retain_precise_typed_reasons() -> Result<(), buffa::DecodeError> {
    use buffa::{bytes::Buf, DecodeError, DecodeOptions};

    let wire = b"\x0a\x03one\x12\x01\xff";
    for boundary in 0..=wire.len() {
        let (left, right) = wire
            .split_at_checked(boundary)
            .ok_or(DecodeError::UnexpectedEof)?;
        {
            let mut fragments = left.chain(right);
            assert_eq!(
                DecodeOptions::new()
                    .reject_unknown_fields()
                    .decode::<CredentialRecord>(&mut fragments)
                    .err(),
                Some(DecodeError::InvalidUtf8)
            );
        }
    }
    let wire = b"\x12\x08nnnnnnnn\xf8\x01\x01";
    for boundary in 0..=wire.len() {
        let (left, right) = wire
            .split_at_checked(boundary)
            .ok_or(DecodeError::UnexpectedEof)?;
        let mut fragments = left.chain(right);
        assert_eq!(
            DecodeOptions::new()
                .reject_unknown_fields()
                .decode::<EncryptedRecord>(&mut fragments)
                .err(),
            Some(DecodeError::UnknownFieldLimitExceeded)
        );
    }
    Ok(())
}

#[test]
fn export_request_redacts_the_id_and_rejects_a_truncated_identifier() {
    use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1::ExportCredentialRequest;

    let request = ExportCredentialRequest {
        credential_id: SECRET_IDENTIFIER.into(),
    };
    let rendered = format!("{request:?}");
    assert!(rendered.contains("[REDACTED]"));
    assert!(!rendered.contains(SECRET_IDENTIFIER));
    let mut wire = zeroize::Zeroizing::new(request.encode_to_vec());
    assert!(ExportCredentialRequest::decode_from_slice(&wire).is_ok());
    assert!(wire.pop().is_some());
    assert!(ExportCredentialRequest::decode_from_slice(&wire).is_err());
}
