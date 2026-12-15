// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Atomic OpenID4VCI issuance commit invariants.

use buffa::{EnumValue, Message, MessageField};
use openid4vci_proto::generated::proto::reallyme::openid4vci::v1 as openid4vci_pb;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::convert::{
    build_openid4vci_issuance_commit, credential_record_from_proto, flow_snapshot_from_proto,
    issuance_commit_from_proto, issuance_commit_to_proto, ConvertError, ConvertErrorReason,
};
use reallyme_wallet_types as wallet;
use thiserror::Error;

#[derive(Debug, Error)]
enum TestError {
    #[error("wallet type test fixture failed")]
    Wallet(#[from] wallet::WalletTypesError),
    #[error("wallet conversion test fixture failed")]
    Convert(#[from] ConvertError),
    #[error("wallet codec test fixture failed")]
    Proto(#[from] reallyme_wallet_proto_codec::ProtoError),
}

fn timestamp() -> Result<wallet::UnixTimestamp, wallet::WalletTypesError> {
    wallet::UnixTimestamp::from_seconds(1_700_000_000)
}

fn identifier(value: &str) -> Result<wallet::NonEmptyIdentifier, wallet::WalletTypesError> {
    wallet::NonEmptyIdentifier::new(value.to_owned())
}

fn credential_record(id: &str) -> Result<wallet::CredentialRecord, wallet::WalletTypesError> {
    Ok(wallet::CredentialRecord::new(
        identifier(id)?,
        identifier("https://issuer.example")?,
        None,
        Some(wallet::KeyHandleId::new(binding_key_handle(id))?),
        None,
        wallet::CredentialFormat::SdJwtVc,
        wallet::CredentialStatus::Active,
        timestamp()?,
        wallet::EncryptedRecord {
            header: wallet::EncryptedRecordHeader {
                schema_version: 1,
                key_handle_id: wallet::KeyHandleId::new("storage-key".to_owned())?,
                algorithm: wallet::StorageEncryptionAlgorithm::Aes256GcmSiv,
                created_at: timestamp()?,
            },
            nonce: vec![1; wallet::AES_256_GCM_SIV_NONCE_LENGTH],
            aad: vec![2; 16],
            ciphertext: vec![3; 32],
        },
    ))
}

fn binding_key_handle(id: &str) -> String {
    format!("{id}-holder-key")
}

fn issuance_state(ids: &[&str], legacy: bool) -> Vec<u8> {
    let mut state = pb::OpenId4VciIssuanceSnapshot::default();
    state.stage =
        EnumValue::from(pb::OpenId4VciIssuanceStage::OPEN_ID4_VCI_ISSUANCE_STAGE_CREDENTIAL_STORED);
    let offer = openid4vci_pb::CredentialOffer {
        credential_issuer: "https://issuer.example".to_owned().into(),
        credential_configuration_ids: vec!["pid".into()].into(),
        grants: MessageField::none(),
    };
    state.credential_offer = MessageField::some(offer);
    state.access_token_binding_handle = "token-handle-1".to_owned().into();
    if legacy {
        state.wallet_unit_attestation = MessageField::some(pb::WalletUnitAttestation::default());
        let envelope = openid4vci_pb::CredentialEnvelope {
            credential: Some(openid4vci_pb::credential_envelope::Credential::Compact(
                "credential-envelope".to_owned().into(),
            )),
        };
        let immediate = openid4vci_pb::ImmediateCredentialResponse {
            credentials: vec![envelope].into(),
            notification_id: String::new().into(),
        };
        state.credential_response = MessageField::some(openid4vci_pb::CredentialResponse {
            response: Some(openid4vci_pb::credential_response::Response::Immediate(
                Box::new(immediate),
            )),
        });
        state.credential_record_id = ids.first().copied().unwrap_or_default().to_owned().into();
    } else {
        state.credential_record_ids = ids.iter().map(|id| (*id).into()).collect();
        state.credential_binding_key_handle_ids =
            ids.iter().map(|id| binding_key_handle(id).into()).collect();
    }
    state.encode_to_vec()
}

fn flow_snapshot(ids: &[&str], legacy: bool) -> Result<wallet::FlowSnapshot, TestError> {
    Ok(wallet::FlowSnapshot {
        id: identifier("flow-1")?,
        kind: wallet::FlowKind::Issuance,
        state: issuance_state(ids, legacy),
        state_schema_version: wallet::FlowStateSchemaVersion::V1,
        updated_at: timestamp()?,
    })
}

fn proto_commit(ids: &[&str], legacy: bool) -> Result<pb::OpenId4VciIssuanceCommit, TestError> {
    let records = ids
        .iter()
        .map(|id| credential_record(id))
        .collect::<Result<Vec<_>, _>>()?;
    let commit = build_openid4vci_issuance_commit(
        [7; wallet::OPENID4VCI_ISSUANCE_IDEMPOTENCY_BYTES],
        records,
        flow_snapshot(ids, legacy)?,
        None,
    )?;
    Ok(issuance_commit_to_proto(&commit))
}

fn update_digest_after_valid_change(
    commit: &mut pb::OpenId4VciIssuanceCommit,
) -> Result<(), TestError> {
    let idempotency_key = <[u8; wallet::OPENID4VCI_ISSUANCE_IDEMPOTENCY_BYTES]>::try_from(
        commit.idempotency_key.as_slice(),
    )
    .map_err(|_| ConvertError::new(ConvertErrorReason::InvalidIdempotencyKey))?;
    let records = commit
        .credential_records
        .iter()
        .map(credential_record_from_proto)
        .collect::<Result<Vec<_>, _>>()?;
    let snapshot = commit
        .flow_snapshot
        .as_option()
        .ok_or(ConvertError::new(ConvertErrorReason::MissingRequiredField))
        .and_then(flow_snapshot_from_proto)?;
    let rebuilt = build_openid4vci_issuance_commit(idempotency_key, records, snapshot, None)?;
    commit.request_digest = rebuilt.request_digest().to_vec().into();
    Ok(())
}

#[test]
fn canonical_batch_ids_round_trip_and_legacy_single_decodes() -> Result<(), TestError> {
    let commit = issuance_commit_from_proto(&proto_commit(&["record-a", "record-b"], false)?)?;
    let encoded = issuance_commit_to_proto(&commit);
    let snapshot = encoded
        .flow_snapshot
        .as_option()
        .ok_or(ConvertError::new(ConvertErrorReason::MissingRequiredField))?;
    let decoded = pb::OpenId4VciIssuanceSnapshot::decode(&mut snapshot.state.as_slice())
        .map_err(|_| ConvertError::new(ConvertErrorReason::InvalidFlowStatePayload))?;
    assert!(decoded.credential_record_id.is_empty());
    assert_eq!(
        decoded
            .credential_record_ids
            .iter()
            .map(|id| id.as_str())
            .collect::<Vec<_>>(),
        ["record-a", "record-b"]
    );

    let legacy = issuance_commit_from_proto(&proto_commit(&["record-a"], true)?)?;
    assert_eq!(legacy.credential_records().len(), 1);

    let response_ordered =
        issuance_commit_from_proto(&proto_commit(&["record-z", "record-a"], false)?)?;
    assert_eq!(
        response_ordered
            .credential_records()
            .iter()
            .map(|record| record.id.as_str())
            .collect::<Vec<_>>(),
        ["record-z", "record-a"]
    );
    Ok(())
}

#[test]
fn accepts_batch_credentials_in_an_order_independent_of_proofs() -> Result<(), TestError> {
    let mut commit = proto_commit(&["record-a", "record-b"], false)?;
    let snapshot = commit
        .flow_snapshot
        .as_option_mut()
        .ok_or(ConvertError::new(ConvertErrorReason::MissingRequiredField))?;
    let mut state = pb::OpenId4VciIssuanceSnapshot::decode(&mut snapshot.state.as_slice())
        .map_err(|_| ConvertError::new(ConvertErrorReason::InvalidFlowStatePayload))?;
    state.credential_binding_key_handle_ids = state
        .credential_binding_key_handle_ids
        .iter()
        .rev()
        .cloned()
        .collect();
    snapshot.state = state.encode_to_vec().into();
    update_digest_after_valid_change(&mut commit)?;

    let decoded = issuance_commit_from_proto(&commit)?;

    assert_eq!(decoded.credential_records().len(), 2);
    Ok(())
}

#[test]
fn rejects_duplicate_batch_binding_key_handles() -> Result<(), TestError> {
    let mut commit = proto_commit(&["record-a", "record-b"], false)?;
    commit
        .credential_records
        .get_mut(1)
        .ok_or(ConvertError::new(ConvertErrorReason::MissingRequiredField))?
        .holder_key_handle_id = binding_key_handle("record-a").into();

    assert!(matches!(
        issuance_commit_from_proto(&commit),
        Err(error) if error.reason == ConvertErrorReason::InvalidIssuanceCommit
    ));
    Ok(())
}

#[test]
fn rejects_mismatched_duplicate_and_conflicting_record_ids() -> Result<(), TestError> {
    let mut mismatched = proto_commit(&["record-a"], false)?;
    let snapshot = mismatched
        .flow_snapshot
        .as_option_mut()
        .ok_or(ConvertError::new(ConvertErrorReason::MissingRequiredField))?;
    snapshot.state = issuance_state(&["record-b"], false).into();
    assert!(matches!(
        issuance_commit_from_proto(&mismatched),
        Err(error) if error.reason == ConvertErrorReason::InvalidIssuanceCommit
    ));

    let mut duplicate = proto_commit(&["record-a", "record-b"], false)?;
    duplicate
        .credential_records
        .get_mut(1)
        .ok_or(ConvertError::new(ConvertErrorReason::MissingRequiredField))?
        .id = "record-a".to_owned().into();
    assert!(matches!(
        issuance_commit_from_proto(&duplicate),
        Err(error) if error.reason == ConvertErrorReason::InvalidIssuanceCommit
    ));

    let mut conflicting = proto_commit(&["record-a"], false)?;
    let snapshot = conflicting
        .flow_snapshot
        .as_option_mut()
        .ok_or(ConvertError::new(ConvertErrorReason::MissingRequiredField))?;
    let mut state = pb::OpenId4VciIssuanceSnapshot::decode(&mut snapshot.state.as_slice())
        .map_err(|_| ConvertError::new(ConvertErrorReason::InvalidFlowStatePayload))?;
    state.credential_record_id = "record-a".to_owned().into();
    snapshot.state = state.encode_to_vec().into();
    assert!(matches!(
        issuance_commit_from_proto(&conflicting),
        Err(error) if error.reason == ConvertErrorReason::InvalidFlowStatePayload
    ));
    Ok(())
}

#[test]
fn rejects_wrong_stage_and_invalid_idempotency() -> Result<(), TestError> {
    let mut wrong_stage = proto_commit(&["record-a"], false)?;
    let snapshot = wrong_stage
        .flow_snapshot
        .as_option_mut()
        .ok_or(ConvertError::new(ConvertErrorReason::MissingRequiredField))?;
    let mut state = pb::OpenId4VciIssuanceSnapshot::decode(&mut snapshot.state.as_slice())
        .map_err(|_| ConvertError::new(ConvertErrorReason::InvalidFlowStatePayload))?;
    state.stage =
        EnumValue::from(pb::OpenId4VciIssuanceStage::OPEN_ID4_VCI_ISSUANCE_STAGE_TOKEN_EXCHANGED);
    snapshot.state = state.encode_to_vec().into();
    assert!(matches!(
        issuance_commit_from_proto(&wrong_stage),
        Err(error) if error.reason == ConvertErrorReason::InvalidFlowStatePayload
    ));

    let mut invalid_key = proto_commit(&["record-a"], false)?;
    invalid_key.idempotency_key.as_mut_slice().fill(0);
    assert!(matches!(
        issuance_commit_from_proto(&invalid_key),
        Err(error) if error.reason == ConvertErrorReason::InvalidIdempotencyKey
    ));
    Ok(())
}

#[test]
fn rejects_untrusted_or_precompleted_notification_outbox() -> Result<(), TestError> {
    let mut commit = proto_commit(&["record-a"], false)?;
    let snapshot = commit
        .flow_snapshot
        .as_option_mut()
        .ok_or(ConvertError::new(ConvertErrorReason::MissingRequiredField))?;
    let mut state = pb::OpenId4VciIssuanceSnapshot::decode(&mut snapshot.state.as_slice())
        .map_err(|_| ConvertError::new(ConvertErrorReason::InvalidFlowStatePayload))?;
    state.notification_id = "notification-1".to_owned().into();
    state.access_token_binding_handle = "token-binding-1".to_owned().into();
    state.notification_endpoint = "https://issuer.example/notify".to_owned().into();
    snapshot.state = state.encode_to_vec().into();

    let mut outbox = pb::OpenId4VciNotificationOutboxEntry::default();
    outbox.credential_issuer = "https://issuer.example".to_owned().into();
    outbox.notification_id = "notification-1".to_owned().into();
    outbox.notification_endpoint = "http://issuer.example/notify".to_owned().into();
    outbox.access_token_binding_handle = "token-binding-1".to_owned().into();
    outbox.delivery_state = EnumValue::from(
        pb::OpenId4VciNotificationDeliveryState::OPEN_ID4_VCI_NOTIFICATION_DELIVERY_STATE_PENDING,
    );
    outbox.updated_at = MessageField::some(pb::UnixTimestamp {
        seconds: timestamp()?.as_seconds(),
    });
    commit.notification_outbox = MessageField::some(outbox.clone());
    assert!(matches!(
        issuance_commit_from_proto(&commit),
        Err(error) if error.reason == ConvertErrorReason::InvalidNotificationEndpoint
    ));

    outbox.notification_endpoint = "https://issuer.example/notify".to_owned().into();
    outbox.delivery_state = EnumValue::from(
        pb::OpenId4VciNotificationDeliveryState::OPEN_ID4_VCI_NOTIFICATION_DELIVERY_STATE_DELIVERED,
    );
    commit.notification_outbox = MessageField::some(outbox.clone());
    assert!(matches!(
        issuance_commit_from_proto(&commit),
        Err(error) if error.reason == ConvertErrorReason::InvalidIssuanceCommit
    ));

    outbox.delivery_state = EnumValue::from(
        pb::OpenId4VciNotificationDeliveryState::OPEN_ID4_VCI_NOTIFICATION_DELIVERY_STATE_PENDING,
    );
    outbox.delivery_attempts = 1;
    commit.notification_outbox = MessageField::some(outbox);
    assert!(matches!(
        issuance_commit_from_proto(&commit),
        Err(error) if error.reason == ConvertErrorReason::InvalidIssuanceCommit
    ));
    Ok(())
}

#[test]
fn builder_is_the_only_source_of_commit_idempotency_material() -> Result<(), TestError> {
    let records = vec![credential_record("record-a")?];
    let commit = build_openid4vci_issuance_commit(
        [1; wallet::OPENID4VCI_ISSUANCE_IDEMPOTENCY_BYTES],
        records,
        flow_snapshot(&["record-a"], false)?,
        None,
    )?;
    assert_eq!(commit.idempotency_key(), &[1; 32]);
    assert_ne!(commit.request_digest(), &[0; 32]);
    Ok(())
}

#[test]
fn builder_rejects_stored_snapshots_that_readers_cannot_accept() -> Result<(), TestError> {
    let base = pb::OpenId4VciIssuanceSnapshot::decode(
        &mut issuance_state(&["record-a"], false).as_slice(),
    )
    .map_err(|_| ConvertError::new(ConvertErrorReason::InvalidFlowStatePayload))?;
    let mut missing_offer = base.clone();
    missing_offer.credential_offer = MessageField::none();
    let mut missing_token = base.clone();
    missing_token.access_token_binding_handle = String::new().into();
    let mut pending = base.clone();
    pending.deferred_transaction_id = "pending-transaction".into();
    pending.deferred_interval_seconds = 1;
    let mut unminimized = base;
    unminimized.credential_request =
        MessageField::some(openid4vci_pb::CredentialRequest::default());
    for state in [missing_offer, missing_token, pending, unminimized] {
        let mut snapshot = flow_snapshot(&["record-a"], false)?;
        snapshot.state = state.encode_to_vec();
        let result = build_openid4vci_issuance_commit(
            [7; wallet::OPENID4VCI_ISSUANCE_IDEMPOTENCY_BYTES],
            vec![credential_record("record-a")?],
            snapshot,
            None,
        );
        assert!(
            matches!(result, Err(error) if error.reason == ConvertErrorReason::InvalidIssuanceCommit)
        );
    }
    Ok(())
}

#[test]
fn built_stored_aggregates_survive_the_persistence_codec() -> Result<(), TestError> {
    for legacy in [false, true] {
        let built = build_openid4vci_issuance_commit(
            [7; wallet::OPENID4VCI_ISSUANCE_IDEMPOTENCY_BYTES],
            vec![credential_record("record-a")?],
            flow_snapshot(&["record-a"], legacy)?,
            None,
        )?;
        let bytes = reallyme_wallet_proto_codec::encode::encode_openid4vci_issuance_commit(&built)?;
        let read = reallyme_wallet_proto_codec::decode::decode_openid4vci_issuance_commit(&bytes)?;
        assert_eq!(read.request_digest(), built.request_digest());
        assert!(read.flow_snapshot() == built.flow_snapshot());
        assert!(read.credential_records() == built.credential_records());
    }
    Ok(())
}

#[test]
fn builder_rejects_a_record_header_that_cannot_be_read_back() -> Result<(), TestError> {
    let mut record = credential_record("record-a")?;
    record.encrypted_payload.header.schema_version = 0;
    let result = build_openid4vci_issuance_commit(
        [7; wallet::OPENID4VCI_ISSUANCE_IDEMPOTENCY_BYTES],
        vec![record],
        flow_snapshot(&["record-a"], false)?,
        None,
    );
    assert!(
        matches!(result, Err(error) if error.reason == ConvertErrorReason::InvalidIssuanceCommit)
    );
    Ok(())
}

#[test]
fn builder_binds_every_record_to_the_offer_metadata_issuer() -> Result<(), TestError> {
    let mut record = credential_record("record-a")?;
    record.issuer_id = identifier("https://different-issuer.example")?;
    let result = build_openid4vci_issuance_commit(
        [7; wallet::OPENID4VCI_ISSUANCE_IDEMPOTENCY_BYTES],
        vec![record],
        flow_snapshot(&["record-a"], false)?,
        None,
    );
    assert!(
        matches!(result, Err(error) if error.reason == ConvertErrorReason::InvalidIssuanceCommit)
    );

    // The issuer claim authenticated from a credential may differ from the
    // metadata issuer; preserving it does not weaken the launch binding.
    let mut record = credential_record("record-a")?;
    record.signed_issuer = Some(wallet::SignedCredentialIssuer::new(
        "https://signed-issuer.example".to_owned(),
    )?);
    let built = build_openid4vci_issuance_commit(
        [7; wallet::OPENID4VCI_ISSUANCE_IDEMPOTENCY_BYTES],
        vec![record],
        flow_snapshot(&["record-a"], false)?,
        None,
    )?;
    let read = issuance_commit_from_proto(&issuance_commit_to_proto(&built))?;
    assert!(read.credential_records() == built.credential_records());
    Ok(())
}

#[test]
fn single_record_snapshot_cannot_name_a_different_holder_key() -> Result<(), TestError> {
    let mut snapshot = flow_snapshot(&["record-a"], true)?;
    let mut state = pb::OpenId4VciIssuanceSnapshot::decode(&mut snapshot.state.as_slice())
        .map_err(|_| ConvertError::new(ConvertErrorReason::InvalidFlowStatePayload))?;
    state
        .credential_binding_key_handle_ids
        .push("another-holder-key".into());
    snapshot.state = state.encode_to_vec();
    let result = build_openid4vci_issuance_commit(
        [7; wallet::OPENID4VCI_ISSUANCE_IDEMPOTENCY_BYTES],
        vec![credential_record("record-a")?],
        snapshot.clone(),
        None,
    );
    assert!(
        matches!(result, Err(error) if error.reason == ConvertErrorReason::InvalidIssuanceCommit)
    );

    state.credential_binding_key_handle_ids = vec![binding_key_handle("record-a").into()].into();
    snapshot.state = state.encode_to_vec();
    let built = build_openid4vci_issuance_commit(
        [7; wallet::OPENID4VCI_ISSUANCE_IDEMPOTENCY_BYTES],
        vec![credential_record("record-a")?],
        snapshot,
        None,
    )?;
    assert!(issuance_commit_from_proto(&issuance_commit_to_proto(&built)).is_ok());
    Ok(())
}

#[test]
fn builder_rechecks_notification_origin_after_outbox_recombination() -> Result<(), TestError> {
    let mut snapshot = flow_snapshot(&["record-a"], false)?;
    let mut state = pb::OpenId4VciIssuanceSnapshot::decode(&mut snapshot.state.as_slice())
        .map_err(|_| ConvertError::new(ConvertErrorReason::InvalidFlowStatePayload))?;
    let mut outbox = wallet::OpenId4VciNotificationOutboxEntry {
        credential_issuer: wallet::SignedCredentialIssuer::new(
            "https://issuer.example".to_owned(),
        )?,
        notification_id: identifier("notification-1")?,
        notification_endpoint: wallet::OpenId4VciNotificationEndpoint::new(
            "https://other.example/notify".to_owned(),
            "https://other.example",
        )?,
        access_token_binding_handle: identifier("token-handle-1")?,
        delivery_state: wallet::OpenId4VciNotificationDeliveryState::Pending,
        delivery_attempts: 0,
        updated_at: timestamp()?,
    };
    state.notification_id = outbox.notification_id.as_str().into();
    state.notification_endpoint = outbox.notification_endpoint.as_str().into();
    snapshot.state = state.encode_to_vec();
    let result = build_openid4vci_issuance_commit(
        [7; wallet::OPENID4VCI_ISSUANCE_IDEMPOTENCY_BYTES],
        vec![credential_record("record-a")?],
        snapshot.clone(),
        Some(outbox.clone()),
    );
    assert!(
        matches!(result, Err(error) if error.reason == ConvertErrorReason::InvalidIssuanceCommit)
    );

    outbox.notification_endpoint = wallet::OpenId4VciNotificationEndpoint::new(
        "https://issuer.example/notify".to_owned(),
        outbox.credential_issuer.as_str(),
    )?;
    state.notification_endpoint = outbox.notification_endpoint.as_str().into();
    snapshot.state = state.encode_to_vec();
    let built = build_openid4vci_issuance_commit(
        [7; wallet::OPENID4VCI_ISSUANCE_IDEMPOTENCY_BYTES],
        vec![credential_record("record-a")?],
        snapshot,
        Some(outbox),
    )?;
    let bytes = reallyme_wallet_proto_codec::encode::encode_openid4vci_issuance_commit(&built)?;
    assert!(reallyme_wallet_proto_codec::decode::decode_openid4vci_issuance_commit(&bytes).is_ok());
    Ok(())
}

#[test]
fn rejects_changed_credential_under_the_same_idempotency_material() -> Result<(), TestError> {
    let mut commit = proto_commit(&["record-a"], false)?;
    let record = commit
        .credential_records
        .get_mut(0)
        .ok_or(ConvertError::new(ConvertErrorReason::InvalidIssuanceCommit))?;
    let payload = record
        .encrypted_payload
        .as_option_mut()
        .ok_or(ConvertError::new(ConvertErrorReason::InvalidIssuanceCommit))?;
    let mut ciphertext = core::mem::take(&mut payload.ciphertext).into_zeroizing();
    ciphertext.push(0xA5);
    payload.ciphertext = core::mem::take(&mut *ciphertext).into();
    assert!(matches!(
        issuance_commit_from_proto(&commit),
        Err(error) if error.reason == ConvertErrorReason::InvalidIdempotencyKey
    ));
    Ok(())
}

#[test]
fn rejects_added_notification_under_the_same_idempotency_material() -> Result<(), TestError> {
    let mut commit = proto_commit(&["record-a"], false)?;
    let snapshot = commit
        .flow_snapshot
        .as_option_mut()
        .ok_or(ConvertError::new(ConvertErrorReason::MissingRequiredField))?;
    let mut state = pb::OpenId4VciIssuanceSnapshot::decode(&mut snapshot.state.as_slice())
        .map_err(|_| ConvertError::new(ConvertErrorReason::InvalidFlowStatePayload))?;
    state.notification_id = "notification-1".to_owned().into();
    state.notification_endpoint = "https://issuer.example/notify".to_owned().into();
    state.access_token_binding_handle = "token-binding-1".to_owned().into();
    snapshot.state = state.encode_to_vec().into();
    let mut outbox = pb::OpenId4VciNotificationOutboxEntry::default();
    outbox.credential_issuer = "https://issuer.example".to_owned().into();
    outbox.notification_id = "notification-1".to_owned().into();
    outbox.notification_endpoint = "https://issuer.example/notify".to_owned().into();
    outbox.access_token_binding_handle = "token-binding-1".to_owned().into();
    outbox.delivery_state = EnumValue::from(
        pb::OpenId4VciNotificationDeliveryState::OPEN_ID4_VCI_NOTIFICATION_DELIVERY_STATE_PENDING,
    );
    outbox.updated_at = MessageField::some(pb::UnixTimestamp {
        seconds: timestamp()?.as_seconds(),
    });
    commit.notification_outbox = MessageField::some(outbox);
    assert!(matches!(
        issuance_commit_from_proto(&commit),
        Err(error) if error.reason == ConvertErrorReason::InvalidIdempotencyKey
    ));
    Ok(())
}

#[test]
fn accepts_cleanup_handle_without_notification_outbox() -> Result<(), TestError> {
    let mut commit = proto_commit(&["record-a"], false)?;
    let snapshot = commit
        .flow_snapshot
        .as_option_mut()
        .ok_or(ConvertError::new(ConvertErrorReason::MissingRequiredField))?;
    let mut state = pb::OpenId4VciIssuanceSnapshot::decode(&mut snapshot.state.as_slice())
        .map_err(|_| ConvertError::new(ConvertErrorReason::InvalidFlowStatePayload))?;
    state.access_token_binding_handle = "token-cleanup-1".to_owned().into();
    snapshot.state = state.encode_to_vec().into();
    update_digest_after_valid_change(&mut commit)?;

    let decoded = issuance_commit_from_proto(&commit)?;

    assert!(decoded.notification_outbox().is_none());
    Ok(())
}
