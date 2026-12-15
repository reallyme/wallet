// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Generated Wallet error outcomes at the operation and replay boundaries.

use buffa::{EnumValue, Message};
use reallyme_ssi_proto::generated::guarded_common::{
    IdentityStackError, IdentityStackErrorDomain as Domain,
};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::{
    decode::decode_wallet_operation_response,
    encode::encode_wallet_operation_response,
    operation_replay::{
        decode_operation_replay_record, encode_operation_replay_record,
        OPERATION_REPLAY_DIGEST_BYTES, OPERATION_REPLAY_SCHEMA_VERSION,
    },
    ProtoErrorReason, ProtoResult,
};

use pb::WalletErrorReason as Reason;

const WALLET_DOMAIN: Domain = Domain::IDENTITY_STACK_ERROR_DOMAIN_WALLET;
const RECORD_NOT_FOUND_CODE: u32 = 12;
const INVALID_INPUT_CODE: u32 = 5;

fn stack_error(domain: EnumValue<Domain>, reason_code: u32) -> IdentityStackError {
    IdentityStackError::default()
        .with_domain(domain)
        .with_reason_code(reason_code)
        .with_correlation_id("fixture-correlation")
}

fn record_not_found() -> pb::WalletError {
    pb::WalletError::default().with_reason(Reason::WALLET_ERROR_REASON_RECORD_NOT_FOUND)
}

fn error_response(error: pb::WalletErrorEnvelope) -> pb::WalletOperationResponse {
    pb::WalletOperationResponse {
        outcome: Some(error.into()),
    }
}

fn journal(response: pb::WalletOperationResponse) -> pb::OperationReplayRecord {
    pb::OperationReplayRecord {
        schema_version: OPERATION_REPLAY_SCHEMA_VERSION,
        request_digest: vec![7; OPERATION_REPLAY_DIGEST_BYTES].into(),
        outcome: Some(response.into()),
        committed_credential_revision: Default::default(),
    }
}

fn assert_invalid(error: pb::WalletErrorEnvelope) {
    let response = error_response(error);
    // Encode directly with the generated messages to exercise each decoder.
    assert!(
        matches!(decode_wallet_operation_response(&response.encode_to_vec()), Err(error)
        if error.reason == ProtoErrorReason::InvalidDto)
    );
    let record = journal(response);
    assert!(
        matches!(decode_operation_replay_record(&record.encode_to_vec()), Err(error)
        if error.reason == ProtoErrorReason::InvalidDto)
    );
}

#[test]
fn consistent_wallet_error_round_trips_with_optional_detail() -> ProtoResult<()> {
    for detail in [
        None,
        Some(pb::wallet_error::Detail::Runtime(
            pb::RuntimeErrorReason::RUNTIME_ERROR_REASON_RECORD_NOT_FOUND.into(),
        )),
    ] {
        let mut wallet = record_not_found();
        wallet.detail = detail;
        let expected = error_response(
            pb::WalletErrorEnvelope::default()
                .with_wallet(wallet)
                .with_stack(stack_error(WALLET_DOMAIN.into(), RECORD_NOT_FOUND_CODE)),
        );
        let wire = encode_wallet_operation_response(&expected)?;
        assert_eq!(decode_wallet_operation_response(&wire)?, expected);
        let replay = journal(expected);
        let wire = encode_operation_replay_record(&replay)?;
        assert_eq!(decode_operation_replay_record(&wire)?, replay);
    }
    Ok(())
}

#[test]
fn missing_error_envelope_members_are_rejected() {
    assert_invalid(pb::WalletErrorEnvelope::default());
    assert_invalid(pb::WalletErrorEnvelope::default().with_wallet(record_not_found()));
    assert_invalid(
        pb::WalletErrorEnvelope::default()
            .with_stack(stack_error(WALLET_DOMAIN.into(), RECORD_NOT_FOUND_CODE)),
    );
}

#[test]
fn unspecified_and_unknown_wallet_reasons_are_rejected() {
    for (reason, code) in [
        (Reason::WALLET_ERROR_REASON_UNSPECIFIED.into(), 0),
        (EnumValue::Unknown(i32::MAX), RECORD_NOT_FOUND_CODE),
        (EnumValue::Unknown(-12), RECORD_NOT_FOUND_CODE),
    ] {
        assert_invalid(
            pb::WalletErrorEnvelope::default()
                .with_wallet(pb::WalletError::default().with_reason(reason))
                .with_stack(stack_error(WALLET_DOMAIN.into(), code)),
        );
    }
}

#[test]
fn foreign_unspecified_and_unknown_stack_domains_are_rejected() {
    for domain in [
        Domain::IDENTITY_STACK_ERROR_DOMAIN_CRYPTO.into(),
        Domain::IDENTITY_STACK_ERROR_DOMAIN_UNSPECIFIED.into(),
        EnumValue::Unknown(i32::MAX),
    ] {
        assert_invalid(
            pb::WalletErrorEnvelope::default()
                .with_wallet(record_not_found())
                .with_stack(stack_error(domain, RECORD_NOT_FOUND_CODE)),
        );
    }
}

#[test]
fn zero_different_and_out_of_range_stack_codes_are_rejected() {
    for code in [0, INVALID_INPUT_CODE, u32::MAX] {
        assert_invalid(
            pb::WalletErrorEnvelope::default()
                .with_wallet(record_not_found())
                .with_stack(stack_error(WALLET_DOMAIN.into(), code)),
        );
    }
}
