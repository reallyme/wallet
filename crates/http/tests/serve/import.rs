// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verify that host-configured admission is reachable through the canonical route.

use super::{
    credential_record, credential_record_to_proto, default_max_body_bytes, id, lifecycle, pb,
    response_bytes, timestamp_at, wallet_proto_from_json, wallet_proto_to_json, wallet_router,
    AllowTestRequests, AxumWalletState, Body, MemoryBackend, Message, MessageField, Request,
    RouteTestError, ServiceExt, StatusCode, CONTENT_TYPE, TEST_TIMEOUT,
};
use reallyme_wallet_runtime::{
    CredentialImportVerifier, RuntimeError, RuntimeErrorReason, RuntimeResult, WalletCoreRuntime,
};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

struct FixtureVerifier(Arc<AtomicUsize>);
impl CredentialImportVerifier for FixtureVerifier {
    fn verify_credential_import(
        &self,
        input: &pb::ImportCredentialRequest,
        context: &pb::CredentialImportVerificationContext,
    ) -> RuntimeResult<pb::CredentialImportReceipt> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let invalid = || RuntimeError::new(RuntimeErrorReason::InvalidRequest);
        let mut record = credential_record_to_proto(&credential_record().map_err(|_| invalid())?);
        record.id = input.credential_id.clone();
        record.signed_issuer = input.signed_issuer.clone();
        record.holder_key_handle_id = input.holder_key_handle_id.clone();
        record.received_at = context.verified_at.clone();
        Ok(pb::CredentialImportReceipt {
            valid_until: MessageField::some(pb::UnixTimestamp { seconds: 120 }),
            context: MessageField::some(context.clone()),
            record: MessageField::some(record),
        })
    }
}

#[tokio::test]
async fn configured_import_round_trips_proto_and_json_with_one_storage_write(
) -> Result<(), RouteTestError> {
    let evidence = lifecycle::WalletLifecycleEvidenceRecord {
        id: id("provisioned")?,
        wallet_instance_id: id("wallet-unit-1")?,
        kind: lifecycle::WalletLifecycleEvidenceKind::Backup,
        event: lifecycle::WalletLifecycleEvent::CompleteProvisioning,
        occurred_at: timestamp_at(10)?,
        authority_id: id("authority-1")?,
        evidence_ref: id("evidence-1")?,
        evidence_digest: vec![1; 32],
    };
    let record = lifecycle::restore_wallet_lifecycle(
        id("wallet-unit-1")?,
        lifecycle::WalletLifecycleState::Active,
        timestamp_at(10)?,
        Some(evidence.event),
        None,
        None,
        Some(evidence),
    )
    .map_err(|_| RouteTestError::State)?;
    let mut backend = MemoryBackend::default();
    backend.lifecycles.insert("wallet-unit-1".into(), record);
    let calls = Arc::new(AtomicUsize::new(0));
    let runtime = WalletCoreRuntime::new(backend)
        .with_credential_import_verifier(FixtureVerifier(Arc::clone(&calls)));
    let state = AxumWalletState::with_runtime(
        runtime,
        default_max_body_bytes(),
        TEST_TIMEOUT,
        AllowTestRequests,
    )
    .map_err(|_| RouteTestError::State)?;
    let router = wallet_router(state);
    let mut request = pb::WalletOperationRequest::default();
    request.idempotency_key = vec![1; 32].into();
    request.operation = pb::ImportCredentialRequest {
        wallet_instance_id: "wallet-unit-1".into(),
        credential_id: "credential-1".into(),
        issuer_id: "issuer-1".into(),
        signed_issuer: "https://issuer.example".into(),
        holder_key_handle_id: "holder-key-1".into(),
        format: reallyme_wallet_proto_codec::convert::credential_format_to_proto(
            super::wallet::CredentialFormat::SdJwtVc,
        )
        .into(),
        material: Some(pb::import_credential_request::Material::EncodedCredential(
            vec![1, 2, 3].into(),
        )),
    }
    .into();
    for content_type in ["application/proto", "application/json"] {
        let body = if content_type == "application/proto" {
            request.encode_to_vec()
        } else {
            wallet_proto_to_json(&request)
                .map_err(|_| RouteTestError::Response)?
                .as_bytes()
                .to_vec()
        };
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/reallyme.wallet.v1.WalletCoreService/WalletOperation")
                    .header(CONTENT_TYPE, content_type)
                    .body(Body::from(body))
                    .map_err(|_| RouteTestError::Request)?,
            )
            .await
            .map_err(|_| RouteTestError::Response)?;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response_bytes(response).await?;
        let response = if content_type == "application/proto" {
            pb::WalletOperationResponse::decode(&mut bytes.as_ref())
                .map_err(|_| RouteTestError::Response)?
        } else {
            wallet_proto_from_json::<pb::WalletOperationResponse>(
                core::str::from_utf8(&bytes).map_err(|_| RouteTestError::Response)?,
            )
            .map_err(|_| RouteTestError::Response)?
        };
        assert!(
            matches!(response.outcome.as_ref(), Some(pb::wallet_operation_response::Outcome::Result(result))
            if matches!(result.result.as_ref(), Some(pb::wallet_operation_result::Result::ImportCredential(import)) if import.credential_id == "credential-1"))
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    Ok(())
}
