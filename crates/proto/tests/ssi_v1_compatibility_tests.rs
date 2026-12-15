// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Compatibility of legacy Wallet v1 binary imports with generated SSI identifiers.

#![cfg(feature = "generated")]

use buffa::Message;
use reallyme_ssi_proto::generated::proto::identity::credential::v1 as ssi;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as wallet;
use wallet::__buffa::oneof::import_credential_request::Material;

// Encoded with the previous v1 descriptor, which named these fields
// issuerReference and subject.subjectReference.
const PRIOR_V1_IMPORT: &[u8] = b"\x0a\x0ewallet-wire-v1\x3a\x32\x0a\x30\x22\x15\x0a\x13did:example:fixture\x4a\x17\x0a\x15\x0a\x13did:example:fixture";
const CURRENT_V1_JSON: &str = r#"{
  "walletInstanceId": "wallet-wire-v1",
  "nativeCredential": {
    "credential": {
      "issuerIdentifier": {"did": "did:example:fixture"},
      "credentialSubject": {
        "credentialSubjectIdentifier": {"did": "did:example:fixture"}
      }
    }
  }
}"#;

#[test]
#[allow(clippy::expect_used, clippy::panic)]
fn prior_v1_wire_bytes_use_role_specific_generated_types() {
    let mut prior_bytes = PRIOR_V1_IMPORT;
    let request = wallet::ImportCredentialRequest::decode(&mut prior_bytes)
        .expect("prior v1 credential import decodes");
    let Some(Material::NativeCredential(native)) = request.material.as_ref() else {
        panic!("fixture must contain a native credential");
    };
    let envelope = native
        .credential
        .as_option()
        .expect("credential is present");
    let issuer: &ssi::IssuerIdentifier = envelope
        .issuer_identifier
        .as_option()
        .expect("issuer identifier is present");
    let subject: &ssi::CredentialSubjectIdentifier = envelope
        .credential_subject
        .as_option()
        .expect("subject is present")
        .credential_subject_identifier
        .as_option()
        .expect("subject identifier is present");
    assert!(matches!(
        issuer.kind.as_ref(),
        Some(ssi::__buffa::oneof::issuer_identifier::Kind::Did(value))
            if core::ops::Deref::deref(value) == "did:example:fixture"
    ));
    assert!(matches!(
        subject.kind.as_ref(),
        Some(ssi::__buffa::oneof::credential_subject_identifier::Kind::Did(value))
            if core::ops::Deref::deref(value) == "did:example:fixture"
    ));
    assert_eq!(
        request.try_encode_to_vec().expect("re-encode fixture"),
        PRIOR_V1_IMPORT
    );
}

#[test]
#[allow(clippy::expect_used)]
fn generated_protojson_uses_the_role_specific_keys() {
    let request: wallet::ImportCredentialRequest =
        serde_json::from_str(CURRENT_V1_JSON).expect("current v1 JSON decodes");
    assert_eq!(
        request.try_encode_to_vec().expect("encode fixture"),
        PRIOR_V1_IMPORT
    );
    assert_eq!(
        serde_json::to_value(&request).expect("serialize fixture"),
        serde_json::from_str::<serde_json::Value>(CURRENT_V1_JSON).expect("parse JSON fixture")
    );
}

#[test]
fn generated_protojson_rejects_conflicting_issuer_identifier_kinds() {
    let conflicting = CURRENT_V1_JSON.replace(
        r#""issuerIdentifier": {"did": "did:example:fixture"}"#,
        r#""issuerIdentifier": {"did": "did:example:fixture", "uri": "https://issuer.example"}"#,
    );
    assert!(serde_json::from_str::<wallet::ImportCredentialRequest>(&conflicting).is_err());
}
