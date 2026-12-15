// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native DID import framing, protected intent references, and terminal outcomes.

use buffa::Message;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1::{
    self as pb, portable_did_assertion_key_import_response::Outcome,
    PortableDidAssertionKeyImportFailureReason as Failure,
};
use reallyme_wallet_proto_codec::{
    portable_did_assertion_key_import::{
        decode_portable_did_assertion_key_import_request,
        decode_portable_did_assertion_key_import_response,
        encode_portable_did_assertion_key_import_request,
        encode_portable_did_assertion_key_import_response,
    },
    ProtoErrorReason, ProtoResult,
};

#[test]
fn request_round_trips_the_exact_wallet_target_and_opaque_intent() -> ProtoResult<()> {
    let request = request();
    let wire = encode_portable_did_assertion_key_import_request(&request)?;
    assert_eq!(
        decode_portable_did_assertion_key_import_request(&wire)?,
        request
    );

    // The native request also preserves the target for a provider to return a
    // typed unsupported-profile decision for a different, well-formed method.
    let other = request
        .with_did("did:web:example.test:holder")
        .with_verification_method_id("did:web:example.test:holder#assertion");
    let wire = encode_portable_did_assertion_key_import_request(&other)?;
    assert_eq!(
        decode_portable_did_assertion_key_import_request(&wire)?,
        other
    );
    Ok(())
}

#[test]
fn request_accepts_the_exact_framing_bounds() -> ProtoResult<()> {
    let did = format!("did:me:{}", "a".repeat(1_015));
    let method = format!("{did}#k");
    let request = request()
        .with_did(did)
        .with_verification_method_id(method)
        .with_expected_current_core("b".repeat(128));
    let wire = encode_portable_did_assertion_key_import_request(&request)?;
    assert_eq!(
        decode_portable_did_assertion_key_import_request(&wire)?,
        request
    );
    Ok(())
}

#[test]
fn request_rejects_ambiguous_targets_and_invalid_intent_references() {
    let request = request();
    for invalid in [
        request.clone().with_did("did:me:me1holder?versionId=1"),
        request.clone().with_did("did:me:"),
        request
            .clone()
            .with_verification_method_id("did:me:me1other#assertion"),
        request
            .clone()
            .with_verification_method_id("did:me:me1holder#"),
        request
            .clone()
            .with_verification_method_id("did:me:me1holder#assertion#other"),
        request.clone().with_expected_current_core(""),
        request.clone().with_expected_current_core("b".repeat(129)),
        request.clone().with_expected_current_core("bafy invalid"),
        request.clone().with_custody_intent_reference(vec![0; 32]),
        request.clone().with_custody_intent_reference(vec![1; 31]),
        request.with_custody_intent_reference(vec![1; 33]),
    ] {
        assert_eq!(
            encode_portable_did_assertion_key_import_request(&invalid)
                .err()
                .map(|error| error.reason),
            Some(ProtoErrorReason::InvalidDto)
        );
        assert_eq!(
            decode_portable_did_assertion_key_import_request(&invalid.encode_to_vec())
                .err()
                .map(|error| error.reason),
            Some(ProtoErrorReason::InvalidDto)
        );
    }
}

#[test]
fn request_rejects_oversized_unknown_and_noncanonical_wire_fields() -> ProtoResult<()> {
    let oversized = [0; 2_305];
    assert_eq!(
        decode_portable_did_assertion_key_import_request(&oversized)
            .err()
            .map(|error| error.reason),
        Some(ProtoErrorReason::MessageTooLarge)
    );
    let mut wire = encode_portable_did_assertion_key_import_request(&request())?;
    // A second value for the optimistic head cannot replace its earlier value.
    wire.extend_from_slice(&[0x1a, 1, b'b']);
    assert_eq!(
        decode_portable_did_assertion_key_import_request(&wire)
            .err()
            .map(|error| error.reason),
        Some(ProtoErrorReason::InvalidDto)
    );
    let mut wire = encode_portable_did_assertion_key_import_request(&request())?;
    wire.extend_from_slice(&[0x28, 1]);
    assert_eq!(
        decode_portable_did_assertion_key_import_request(&wire)
            .err()
            .map(|error| error.reason),
        Some(ProtoErrorReason::UnknownFieldLimitExceeded)
    );
    Ok(())
}

#[test]
fn response_preserves_the_original_receipt_and_each_typed_failure() -> ProtoResult<()> {
    let receipt = pb::PortableDidAssertionKeyImportReceipt::default()
        .with_key_record_id("assertion-key-1")
        .with_revision(pb::RecordRevision { value: 7 });
    let success = pb::PortableDidAssertionKeyImportResponse::default().with_outcome(receipt.into());
    let wire = encode_portable_did_assertion_key_import_response(&success)?;
    assert_eq!(
        decode_portable_did_assertion_key_import_response(&wire)?,
        success
    );
    for reason in [
        Failure::InvalidTarget,
        Failure::Denied,
        Failure::AuthorizationExpired,
        Failure::Conflict,
        Failure::UnsupportedProfile,
        Failure::Unavailable,
    ] {
        let response = failure(reason);
        let wire = encode_portable_did_assertion_key_import_response(&response)?;
        assert_eq!(
            decode_portable_did_assertion_key_import_response(&wire)?,
            response
        );
    }
    Ok(())
}

#[test]
fn response_requires_a_nonzero_revision_or_a_known_failure() {
    let absent_outcome = pb::PortableDidAssertionKeyImportResponse::default();
    let zero_revision = pb::PortableDidAssertionKeyImportReceipt::default()
        .with_key_record_id("assertion-key-1")
        .with_revision(pb::RecordRevision { value: 0 });
    let missing_id = pb::PortableDidAssertionKeyImportReceipt::default()
        .with_revision(pb::RecordRevision { value: 7 });
    let missing_revision =
        pb::PortableDidAssertionKeyImportReceipt::default().with_key_record_id("assertion-key-1");
    for invalid in [
        absent_outcome,
        pb::PortableDidAssertionKeyImportResponse::default().with_outcome(zero_revision.into()),
        pb::PortableDidAssertionKeyImportResponse::default().with_outcome(missing_id.into()),
        pb::PortableDidAssertionKeyImportResponse::default().with_outcome(missing_revision.into()),
        failure(Failure::Unspecified),
    ] {
        assert_eq!(
            encode_portable_did_assertion_key_import_response(&invalid)
                .err()
                .map(|error| error.reason),
            Some(ProtoErrorReason::InvalidDto)
        );
    }
    assert_eq!(
        decode_portable_did_assertion_key_import_response(&[0; 513])
            .err()
            .map(|error| error.reason),
        Some(ProtoErrorReason::MessageTooLarge)
    );
    assert_eq!(
        decode_portable_did_assertion_key_import_response(&[0x10, 0x7f])
            .err()
            .map(|error| error.reason),
        Some(ProtoErrorReason::InvalidDto)
    );
}

fn request() -> pb::PortableDidAssertionKeyImportRequest {
    pb::PortableDidAssertionKeyImportRequest::default()
        .with_did("did:me:me1holder")
        .with_verification_method_id("did:me:me1holder#assertion")
        .with_expected_current_core("bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku")
        .with_custody_intent_reference(vec![0x5a; 32])
}

fn failure(reason: Failure) -> pb::PortableDidAssertionKeyImportResponse {
    pb::PortableDidAssertionKeyImportResponse::default()
        .with_outcome(Outcome::Failure(reason.into()))
}
