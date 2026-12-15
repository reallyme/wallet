// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Persistence boundaries for a synthetic, issuer-authorized refresh intent.

use buffa::Message;
use pb::credential_refresh_checkpoint::Stage;
use pb::CredentialRefreshCheckpoint as Checkpoint;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::credential_refresh::{
    decode_credential_refresh_checkpoint as decode, encode_credential_refresh_checkpoint as encode,
    validate_credential_refresh_transition as transition,
};
use reallyme_wallet_proto_codec::{ProtoError, ProtoErrorReason, ProtoResult};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

fn target() -> pb::CredentialRefreshTarget {
    pb::CredentialRefreshTarget::default()
        .with_wallet_instance_id("wallet-a")
        .with_holder_key_handle_id("holder-a")
        .with_credential_id("credential-a")
        .with_expected_revision(pb::RecordRevision { value: 8 })
        .with_predecessor_sha256(vec![1; 32])
        .with_issuer_audience("https://issuer.example")
        .with_idempotency_key("stable-refresh_1")
        .with_issuer_intent_sha256(vec![2; 32])
}

fn operation() -> pb::CredentialRefreshOperation {
    pb::CredentialRefreshOperation::default()
        .with_target(target())
        .with_operation_reference(vec![3; 32])
}

fn receipt() -> pb::CredentialRefreshCommit {
    pb::CredentialRefreshCommit::default()
        .with_operation(operation())
        .with_successor_sha256(vec![4; 32])
        .with_issuer_receipt_sha256(vec![5; 32])
        .with_committed_revision(pb::RecordRevision { value: 9 })
}

fn prepared(value: pb::CredentialRefreshTarget) -> Checkpoint {
    Checkpoint::default().with_stage(Stage::Prepared(Box::new(value)))
}

fn challenged(value: pb::CredentialRefreshOperation) -> Checkpoint {
    Checkpoint::default().with_stage(Stage::Challenged(Box::new(value)))
}

fn committed(value: pb::CredentialRefreshCommit) -> Checkpoint {
    Checkpoint::default().with_stage(Stage::Committed(Box::new(value)))
}

fn reject<T>(result: ProtoResult<T>) {
    assert_eq!(
        result.err(),
        Some(ProtoError::new(ProtoErrorReason::InvalidDto))
    );
}

#[test]
fn persist_each_stage_and_accept_only_the_same_retry() -> ProtoResult<()> {
    let mut previous = None;
    for checkpoint in [
        prepared(target()),
        challenged(operation()),
        committed(receipt()),
    ] {
        transition(previous.as_ref(), &checkpoint)?;
        let reopened = decode(&encode(&checkpoint)?)?;
        assert_eq!(reopened, checkpoint);
        transition(Some(&reopened), &checkpoint)?;
        previous = Some(reopened);
    }
    Ok(())
}

#[test]
fn reject_skipped_rolled_back_or_rebound_attempts() {
    let start = prepared(target());
    let bound = challenged(operation());
    let done = committed(receipt());
    reject(transition(None, &bound));
    reject(transition(None, &done));
    reject(transition(Some(&start), &done));
    reject(transition(Some(&bound), &start));
    reject(transition(Some(&done), &bound));
    for changed in [
        target().with_wallet_instance_id("wallet-b"),
        target().with_holder_key_handle_id("holder-b"),
        target().with_credential_id("credential-b"),
        target().with_expected_revision(pb::RecordRevision { value: 7 }),
        target().with_predecessor_sha256(vec![6; 32]),
        target().with_issuer_audience("https://other.example"),
        target().with_idempotency_key("stable-refresh_2"),
        target().with_issuer_intent_sha256(vec![7; 32]),
    ] {
        let replacement = challenged(operation().with_target(changed));
        reject(transition(Some(&start), &replacement));
        reject(transition(Some(&bound), &replacement));
    }
    let foreign = operation().with_operation_reference(vec![8; 32]);
    reject(transition(
        Some(&bound),
        &committed(receipt().with_operation(foreign)),
    ));
    for changed in [
        receipt().with_issuer_receipt_sha256(vec![6; 32]),
        receipt().with_successor_sha256(vec![7; 32]),
        receipt().with_committed_revision(pb::RecordRevision { value: 10 }),
    ] {
        reject(transition(Some(&done), &committed(changed)));
    }
}

#[test]
fn reject_malformed_and_non_advancing_records_on_both_boundaries() {
    for checkpoint in [
        Checkpoint::default(),
        prepared(target().with_wallet_instance_id("")),
        prepared(target().with_holder_key_handle_id("../key")),
        prepared(target().with_credential_id("x".repeat(257))),
        prepared(target().with_expected_revision(pb::RecordRevision { value: 0 })),
        prepared(target().with_expected_revision(pb::RecordRevision { value: u64::MAX })),
        prepared(target().with_predecessor_sha256(vec![1; 31])),
        prepared(target().with_issuer_intent_sha256(vec![0; 32])),
        prepared(target().with_issuer_audience("https://issuer.example ")),
        prepared(target().with_idempotency_key("x".repeat(15))),
        prepared(target().with_idempotency_key("x".repeat(65))),
        prepared(target().with_idempotency_key("stable-refresh/1")),
        challenged(pb::CredentialRefreshOperation::default()),
        challenged(operation().with_operation_reference(vec![3; 33])),
        committed(pb::CredentialRefreshCommit::default()),
        committed(receipt().with_successor_sha256(vec![1; 32])),
        committed(receipt().with_issuer_receipt_sha256(vec![5; 31])),
        committed(receipt().with_committed_revision(pb::RecordRevision { value: 8 })),
        committed(receipt().with_committed_revision(pb::RecordRevision { value: 7 })),
    ] {
        reject(encode(&checkpoint));
        reject(decode(&Zeroizing::new(checkpoint.encode_to_vec())));
    }
}

#[test]
fn reject_duplicate_stages_and_oversized_frames() -> ProtoResult<()> {
    let mut wire = encode(&prepared(target()))?;
    wire.extend_from_slice(&encode(&committed(receipt()))?);
    reject(decode(&wire));
    assert_eq!(
        decode(&[0; 4097]).err(),
        Some(ProtoError::new(ProtoErrorReason::MessageTooLarge))
    );
    Ok(())
}

#[test]
fn checkpoint_owners_redact_and_wipe_private_fields() {
    fn guarded<T: ZeroizeOnDrop>() {}
    guarded::<Checkpoint>();
    guarded::<pb::CredentialRefreshOperation>();
    guarded::<pb::CredentialRefreshCommit>();
    guarded::<pb::CredentialRefreshTarget>();
    let mut saved = committed(receipt());
    let debug = format!("{saved:?}");
    assert!(!debug.contains("stable-refresh"));
    assert!(!debug.contains("holder-a"));
    saved.zeroize();
    assert!(saved.stage.is_none());
}

#[test]
fn committed_refresh_matches_the_buf_wire_vector() -> ProtoResult<()> {
    // Buf's independent encoder fixes field numbers and the nested stage tags.
    const COMMITTED_SHA256: [u8; 32] = [
        0xca, 0xc9, 0x6a, 0x74, 0x6d, 0xe8, 0xa2, 0x96, 0x77, 0x7d, 0x40, 0x4e, 0xf, 0x73, 0x56,
        0xdf, 0x72, 0x23, 0xce, 0xa1, 0x86, 0x6c, 0x7c, 0x9c, 0x3e, 0xd2, 0xfe, 0xea, 0xdd, 0x26,
        0xb7, 0x6,
    ];
    let wire = encode(&committed(receipt()))?;
    assert_eq!(
        crypto_sha2_256::digest(&wire).into_bytes(),
        COMMITTED_SHA256
    );
    Ok(())
}
