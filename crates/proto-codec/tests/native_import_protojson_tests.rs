// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Canonical Wallet ProtoJSON coverage for native credential imports.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1::WalletOperationRequest;
use reallyme_wallet_proto_codec::{
    wallet_proto_from_json, wallet_proto_to_json, ProtoError, ProtoErrorReason,
};

const CURRENT_IMPORT: &str = r#"{
  "importCredential": {
    "nativeCredential": {
      "credential": {
        "issuerIdentifier": {"did": "did:example:issuer"},
        "credentialSubject": {
          "credentialSubjectIdentifier": {"did": "did:example:subject"}
        }
      }
    }
  }
}"#;

#[test]
fn native_import_round_trips_ssi_v1_role_names() -> Result<(), ProtoError> {
    let decoded = wallet_proto_from_json::<WalletOperationRequest>(CURRENT_IMPORT)?;
    let encoded = wallet_proto_to_json(&decoded)?;
    assert!(encoded.contains(r#""issuerIdentifier":{"did":"did:example:issuer"}"#));
    assert!(encoded.contains(
        r#""credentialSubject":{"credentialSubjectIdentifier":{"did":"did:example:subject"}}"#
    ));
    assert_eq!(
        wallet_proto_from_json::<WalletOperationRequest>(&encoded)?,
        decoded
    );
    Ok(())
}

#[test]
fn legacy_protojson_names_require_migration() {
    for (current, legacy) in [
        ("issuerIdentifier", "issuerReference"),
        ("credentialSubject", "subject"),
        ("credentialSubjectIdentifier", "subjectReference"),
    ] {
        // Check each field independently so rejection does not depend on which
        // obsolete key the generated SSI decoder encounters first.
        let old = CURRENT_IMPORT.replace(&format!("\"{current}\""), &format!("\"{legacy}\""));
        assert!(matches!(
            wallet_proto_from_json::<WalletOperationRequest>(&old),
            Err(error) if error.reason == ProtoErrorReason::JsonDeserialize
        ));
    }
}
