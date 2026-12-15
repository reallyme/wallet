// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Issued-credential import and wallet-attestation flow tests.

#[test]
fn imports_validated_credential_after_immediate_response() -> Result<(), TestError> {
    let session = token_exchanged_session_with_attestation()?;
    let session = record_openid4vci_credential_request(session, &request()?, timestamp(15)?)?;
    let response = CredentialResponse::immediate(
        vec![CredentialEnvelope {
            credential: CredentialPayload::Json(json!({"vct": "pid"})),
        }],
        None,
    )?;
    let session = record_openid4vci_credential_response(session, response)?;

    let (session, record) =
        import_openid4vci_issued_credential(session, credential_record(CredentialStatus::Active)?)?;

    assert_eq!(record.id.as_str(), "credential-1");
    assert!(matches!(
        &session.state,
        IssuanceState::CredentialStored { credential_ids }
            if credential_ids.len() == 1 && credential_ids[0].as_str() == "credential-1"
    ));
    Ok(())
}

#[test]
fn preserves_distinct_authenticated_signed_issuer() -> Result<(), TestError> {
    let session = token_exchanged_session_with_attestation()?;
    let session = record_openid4vci_credential_request(session, &request()?, timestamp(15)?)?;
    let response = CredentialResponse::immediate(
        vec![CredentialEnvelope {
            credential: CredentialPayload::Json(json!({"vct": "pid"})),
        }],
        None,
    )?;
    let session = record_openid4vci_credential_response(session, response)?;
    let mut record = credential_record(CredentialStatus::Active)?;
    record.signed_issuer = Some(SignedCredentialIssuer::new(
        "https://credential-signer.example".to_owned(),
    )?);

    let (_, imported) = import_openid4vci_issued_credential(session, record)?;

    assert!(matches!(
        imported.signed_issuer.as_ref(),
        Some(issuer) if issuer.as_str() == "https://credential-signer.example"
    ));
    Ok(())
}

#[test]
fn rejects_record_bound_to_different_metadata_issuer() -> Result<(), TestError> {
    let session = token_exchanged_session_with_attestation()?;
    let session = record_openid4vci_credential_request(session, &request()?, timestamp(15)?)?;
    let response = CredentialResponse::immediate(
        vec![CredentialEnvelope {
            credential: CredentialPayload::Json(json!({"vct": "pid"})),
        }],
        None,
    )?;
    let session = record_openid4vci_credential_response(session, response)?;
    let mut record = credential_record(CredentialStatus::Active)?;
    record.issuer_id = id("https://different-issuer.example")?;

    let result = import_openid4vci_issued_credential(session, record);

    assert!(matches!(
        result,
        Err(error) if error.reason == FlowErrorReason::InvalidCredentialReceipt
    ));
    Ok(())
}

#[test]
fn rejects_a_missing_verifier_result_or_mismatched_import_binding() -> Result<(), TestError> {
    let session = token_exchanged_session_with_attestation()?;
    let session = record_openid4vci_credential_request(session, &request()?, timestamp(15)?)?;
    let response = CredentialResponse::immediate(
        vec![CredentialEnvelope {
            credential: CredentialPayload::Json(json!({"vct": "pid"})),
        }],
        None,
    )?;
    let session = record_openid4vci_credential_response(session, response)?;
    let mut missing_key = credential_record(CredentialStatus::Active)?;
    missing_key.holder_key_handle_id = None;
    let mut wrong_key = credential_record(CredentialStatus::Active)?;
    wrong_key.holder_key_handle_id = Some(second_credential_key_handle_id()?);
    let mut wrong_time = credential_record(CredentialStatus::Active)?;
    wrong_time.received_at = timestamp(17)?;

    for records in [vec![], vec![missing_key], vec![wrong_key], vec![wrong_time]] {
        let result = import_openid4vci_issued_credentials(session.clone(), records);
        assert!(matches!(result, Err(error) if error.reason == FlowErrorReason::InvalidCredentialReceipt));
    }
    Ok(())
}

#[test]
fn imports_each_batch_credential_as_a_distinct_inventory_record() -> Result<(), TestError> {
    let session = token_exchanged_batch_session()?;
    let request = batch_request(&session)?;
    let session = record_openid4vci_credential_request(session, &request, timestamp(15)?)?;
    let response = CredentialResponse::immediate(
        vec![
            CredentialEnvelope {
                credential: CredentialPayload::Json(json!({"vct": "pid"})),
            },
            CredentialEnvelope {
                credential: CredentialPayload::Json(json!({"vct": "pid"})),
            },
        ],
        None,
    )?;
    let session = record_openid4vci_credential_response(session, response)?;
    let first = credential_record(CredentialStatus::Active)?;
    let mut second = credential_record(CredentialStatus::Active)?;
    second.id = id("credential-2")?;
    second.holder_key_handle_id = Some(second_credential_key_handle_id()?);

    let (session, records) = import_openid4vci_issued_credentials(session, vec![first, second])?;

    assert_eq!(records.len(), 2);
    assert!(matches!(
        &session.state,
        IssuanceState::CredentialStored { credential_ids }
            if credential_ids.len() == 2
                && credential_ids[0].as_str() == "credential-1"
                && credential_ids[1].as_str() == "credential-2"
    ));
    Ok(())
}

#[test]
fn preserves_issuer_response_order_for_batch_storage_commit() -> Result<(), TestError> {
    let session = token_exchanged_batch_session()?;
    let request = batch_request(&session)?;
    let session = record_openid4vci_credential_request(session, &request, timestamp(15)?)?;
    let response = CredentialResponse::immediate(
        vec![
            CredentialEnvelope {
                credential: CredentialPayload::Json(json!({"vct": "pid"})),
            },
            CredentialEnvelope {
                credential: CredentialPayload::Json(json!({"vct": "pid"})),
            },
        ],
        None,
    )?;
    let session = record_openid4vci_credential_response(session, response)?;
    let mut first = credential_record(CredentialStatus::Active)?;
    first.id = id("credential-z")?;
    first.holder_key_handle_id = Some(second_credential_key_handle_id()?);
    let mut second = credential_record(CredentialStatus::Active)?;
    second.id = id("credential-a")?;
    second.holder_key_handle_id = Some(credential_key_handle_id()?);

    let (session, records) = import_openid4vci_issued_credentials(session, vec![first, second])?;

    assert_eq!(records[0].id.as_str(), "credential-z");
    assert_eq!(records[1].id.as_str(), "credential-a");
    assert!(matches!(
        &session.state,
        IssuanceState::CredentialStored { credential_ids }
            if credential_ids.len() == 2
                && credential_ids[0].as_str() == "credential-z"
                && credential_ids[1].as_str() == "credential-a"
    ));
    Ok(())
}

#[test]
fn rejects_batch_receipts_reusing_one_proof_key() -> Result<(), TestError> {
    let session = token_exchanged_batch_session()?;
    let request = batch_request(&session)?;
    let session = record_openid4vci_credential_request(session, &request, timestamp(15)?)?;
    let response = CredentialResponse::immediate(
        vec![
            CredentialEnvelope {
                credential: CredentialPayload::Json(json!({"vct": "pid"})),
            },
            CredentialEnvelope {
                credential: CredentialPayload::Json(json!({"vct": "pid"})),
            },
        ],
        None,
    )?;
    let session = record_openid4vci_credential_response(session, response)?;
    let first = credential_record(CredentialStatus::Active)?;
    let mut second = credential_record(CredentialStatus::Active)?;
    second.id = id("credential-2")?;

    assert!(matches!(
        import_openid4vci_issued_credentials(session, vec![first, second]),
        Err(error) if error.reason == FlowErrorReason::InvalidCredentialReceipt
    ));
    Ok(())
}

#[test]
fn rejects_duplicate_batch_inventory_identifiers() -> Result<(), TestError> {
    let session = token_exchanged_batch_session()?;
    let request = batch_request(&session)?;
    let session = record_openid4vci_credential_request(session, &request, timestamp(15)?)?;
    let response = CredentialResponse::immediate(
        vec![
            CredentialEnvelope {
                credential: CredentialPayload::Json(json!({"vct": "pid"})),
            },
            CredentialEnvelope {
                credential: CredentialPayload::Json(json!({"vct": "pid"})),
            },
        ],
        None,
    )?;
    let session = record_openid4vci_credential_response(session, response)?;
    let first = credential_record(CredentialStatus::Active)?;
    let mut duplicate = credential_record(CredentialStatus::Active)?;
    duplicate.holder_key_handle_id = Some(second_credential_key_handle_id()?);

    assert!(matches!(
        import_openid4vci_issued_credentials(session, vec![first, duplicate]),
        Err(error) if error.reason == FlowErrorReason::InvalidCredentialReceipt
    ));
    Ok(())
}

#[test]
fn rejects_import_before_credential_response() -> Result<(), TestError> {
    let session = token_exchanged_session_with_attestation()?;
    let session = record_openid4vci_credential_request(session, &request()?, timestamp(15)?)?;

    let result =
        import_openid4vci_issued_credential(session, credential_record(CredentialStatus::Active)?);

    assert!(matches!(
        result,
        Err(error) if error.reason == FlowErrorReason::InvalidTransition
    ));
    Ok(())
}

#[test]
fn rejects_deferred_import_before_polling_returns_credentials() -> Result<(), TestError> {
    let session = token_exchanged_session_with_attestation()?;
    let session = record_openid4vci_credential_request(session, &request()?, timestamp(15)?)?;
    let response = CredentialResponse::deferred("txn-1".to_owned(), 30)?;
    let session = record_openid4vci_credential_response(session, response)?;

    let result =
        import_openid4vci_issued_credential(session, credential_record(CredentialStatus::Active)?);

    assert!(matches!(
        result,
        Err(error) if error.reason == FlowErrorReason::InvalidTransition
    ));
    Ok(())
}

#[test]
fn imports_validated_credential_after_deferred_poll_response() -> Result<(), TestError> {
    let session = token_exchanged_session_with_attestation()?;
    let session = record_openid4vci_credential_request(session, &request()?, timestamp(15)?)?;
    let response = CredentialResponse::deferred("txn-1".to_owned(), 30)?;
    let session = record_openid4vci_credential_response(session, response)?;
    let response = CredentialResponse::immediate(
        vec![CredentialEnvelope {
            credential: CredentialPayload::Json(json!({"vct": "pid"})),
        }],
        None,
    )?;
    let session = record_openid4vci_deferred_credential_response(session, response)?;

    let (session, record) =
        import_openid4vci_issued_credential(session, credential_record(CredentialStatus::Active)?)?;

    assert_eq!(record.status(), CredentialStatus::Active);
    assert!(matches!(
        &session.state,
        IssuanceState::CredentialStored { credential_ids }
            if credential_ids.len() == 1 && credential_ids[0].as_str() == "credential-1"
    ));
    Ok(())
}

#[test]
fn rejects_invalid_inventory_record_at_issuance_import() -> Result<(), TestError> {
    let session = token_exchanged_session_with_attestation()?;
    let session = record_openid4vci_credential_request(session, &request()?, timestamp(15)?)?;
    let response = CredentialResponse::immediate(
        vec![CredentialEnvelope {
            credential: CredentialPayload::Json(json!({"vct": "pid"})),
        }],
        None,
    )?;
    let session = record_openid4vci_credential_response(session, response)?;

    let result = import_openid4vci_issued_credential(
        session,
        credential_record(CredentialStatus::Suspended)?,
    );

    assert!(matches!(
        result,
        Err(error) if error.reason == FlowErrorReason::InvalidCredentialReceipt
    ));
    Ok(())
}

#[test]
fn presents_bound_wallet_unit_attestation() -> Result<(), TestError> {
    let session = authorized_session_with_attestation()?;

    let presented = present_openid4vci_wallet_unit_attestation(&session, timestamp(15)?)?;

    assert_eq!(presented.id().as_str(), "wua-1");
    Ok(())
}

#[test]
fn requires_wallet_unit_attestation_before_credential_request() -> Result<(), TestError> {
    let session = start_authorization_code_issuance(offer()?)?;
    let session = record_openid4vci_consent(session, &mut crate::test_support::ApprovedIssuanceConsentProvider)?;
    let session = record_openid4vci_authorized(session)?;
    let session = record_openid4vci_token_exchanged(
        session,
        NonEmptyIdentifier::new("token-handle-1".to_owned())?,
    )?;

    let result = record_openid4vci_credential_request(session, &request()?, timestamp(15)?);

    assert!(matches!(
        result,
        Err(error) if error.reason == FlowErrorReason::WalletUnitAttestationRequired
    ));
    Ok(())
}

#[test]
fn rejects_wallet_unit_attestation_before_user_consent() -> Result<(), TestError> {
    let session = start_authorization_code_issuance(offer()?)?;

    let result = bind_openid4vci_wallet_unit_attestation(session, attestation(20)?, timestamp(15)?);

    assert!(matches!(
        result,
        Err(error) if error.reason == FlowErrorReason::InvalidTransition
    ));
    Ok(())
}

#[test]
fn rejects_expired_wallet_unit_attestation_at_binding() -> Result<(), TestError> {
    let session = start_authorization_code_issuance(offer()?)?;
    let session = record_openid4vci_consent(session, &mut crate::test_support::ApprovedIssuanceConsentProvider)?;

    let result = bind_openid4vci_wallet_unit_attestation(session, attestation(14)?, timestamp(15)?);

    assert!(matches!(
        result,
        Err(error) if error.reason == FlowErrorReason::InvalidWalletUnitAttestation
    ));
    Ok(())
}

#[test]
fn rejects_attestation_rebinding_after_credential_request() -> Result<(), TestError> {
    let session = token_exchanged_session_with_attestation()?;
    let session = record_openid4vci_credential_request(session, &request()?, timestamp(15)?)?;

    let result = bind_openid4vci_wallet_unit_attestation(session, attestation(20)?, timestamp(15)?);

    assert!(matches!(
        result,
        Err(error) if error.reason == FlowErrorReason::InvalidTransition
    ));
    Ok(())
}

#[test]
fn rejects_expired_wallet_unit_attestation_at_presentation() -> Result<(), TestError> {
    use secrecy::SecretBox;

    use crate::{restore_openid4vci_issuance_session, IssuanceCheckpointKey, IssuanceResumeProof};

    let session = authorized_session_with_attestation()?;
    let key = IssuanceCheckpointKey::new(SecretBox::new(Box::new([9; 32])))?;
    let tag = key.seal(&session)?;
    let restored = restore_openid4vci_issuance_session(
        IssuanceState::Authorized,
        offer()?,
        session.issuer_metadata.as_ref(),
        session.grant_type(),
        session.validated_issuance().authorization_server().to_owned(),
        ReuseMethodSet::new(0)
            .map_err(|_| crate::FlowError::new(FlowErrorReason::InvalidOpenId4VciState))?,
        None,
        Vec::new(),
        session.wallet_unit_attestation().cloned(),
        None,
        None,
        None,
        &AcceptProofVerifier,
        Some(IssuanceResumeProof::new(&key, &tag)),
    )?;

    for session in [&session, &restored] {
        let before_expiry = present_openid4vci_wallet_unit_attestation(session, timestamp(19)?)?;
        assert_eq!(before_expiry.id().as_str(), "wua-1");
        for now in [timestamp(9)?, before_expiry.valid_until(), timestamp(21)?] {
            assert!(matches!(
                present_openid4vci_wallet_unit_attestation(session, now),
                Err(error) if error.reason == FlowErrorReason::InvalidWalletUnitAttestation
            ));
        }
    }
    Ok(())
}

#[test]
fn rejects_response_before_credential_request() -> Result<(), TestError> {
    let session = start_authorization_code_issuance(offer()?)?;
    let response = CredentialResponse::deferred("txn-1".to_owned(), 30)?;

    let result = record_openid4vci_credential_response(session, response);

    assert!(matches!(
        result,
        Err(error) if error.reason == FlowErrorReason::InvalidTransition
    ));
    Ok(())
}
