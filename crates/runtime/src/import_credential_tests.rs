// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Admission-boundary tests; the fixture capability deliberately models a
//! verifier, rather than claiming to test any lower-layer signature algorithm.

use super::{
    active_backend, credential_record_to_proto, encrypted_record, mutating_operation_request, pb,
    timestamp_at, wallet, JournalEntry, MemoryBackend, MessageField, RecordRevision, RuntimeError,
    RuntimeErrorReason, TestError, WalletCoreRuntime,
};
use crate::{CredentialImportVerifier, RuntimeResult};
use reallyme_wallet_proto_codec::operation_replay::{
    committed_import_binding, decode_operation_replay_record,
};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

#[derive(Clone, Copy)]
enum Substitution {
    None,
    Wallet,
    Digest,
    Time,
    Id,
    Issuer,
    SignedIssuer,
    Holder,
    Format,
    Status,
    ReceivedAt,
    Encryption,
    MissingContext,
    MissingRecord,
    MissingDeadline,
    ExpiredDecision,
    ExpiresDuringVerification,
    ExactIssuerExpiry,
    AdmissionOutlivesIssuerExpiry,
    IssuerExpiryAtReceipt,
}
struct Verifier {
    calls: Arc<AtomicUsize>,
    substitute: Substitution,
    reject: bool,
}
impl CredentialImportVerifier for Verifier {
    fn verify_credential_import(
        &self,
        request: &pb::ImportCredentialRequest,
        context: &pb::CredentialImportVerificationContext,
    ) -> RuntimeResult<pb::CredentialImportReceipt> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.reject {
            return Err(RuntimeError::new(
                RuntimeErrorReason::CredentialStoreRejected,
            ));
        }
        let invalid = || RuntimeError::new(RuntimeErrorReason::InvalidRequest);
        let mut context = context.clone();
        let record = wallet::CredentialRecord::new(
            wallet::CredentialRecordId::new(request.credential_id.as_str().into())
                .map_err(|_| invalid())?,
            wallet::IssuerId::new(request.issuer_id.as_str().into()).map_err(|_| invalid())?,
            Some(
                wallet::SignedCredentialIssuer::new(request.signed_issuer.as_str().into())
                    .map_err(|_| invalid())?,
            ),
            Some(
                wallet::KeyHandleId::new(request.holder_key_handle_id.as_str().into())
                    .map_err(|_| invalid())?,
            ),
            None,
            wallet::CredentialFormat::SdJwtVc,
            wallet::CredentialStatus::Active,
            timestamp_at(context.verified_at.as_option().ok_or_else(invalid)?.seconds)
                .map_err(|_| invalid())?,
            encrypted_record().map_err(|_| invalid())?,
        );
        let mut record = credential_record_to_proto(&record);
        match self.substitute {
            Substitution::None => {},
            Substitution::Wallet => context.wallet_instance_id = "other-wallet".into(),
            Substitution::Digest => context.request_digest = vec![9;32].into(),
            Substitution::Time => context.verified_at = MessageField::some(pb::UnixTimestamp { seconds: 1 }),
            Substitution::Id => record.id = "other-record".into(),
            Substitution::Issuer => record.issuer_id = "other-issuer".into(),
            Substitution::SignedIssuer => record.signed_issuer = "other-signed-issuer".into(),
            Substitution::Holder => record.holder_key_handle_id = "other-key".into(),
            Substitution::Format => record.format = openid4vci_proto::generated::proto::reallyme::openid4vci::v1::CredentialFormat::CREDENTIAL_FORMAT_JWT_VC_JSON.into(),
            Substitution::Status => record.status = pb::CredentialLifecycleStatus::CREDENTIAL_LIFECYCLE_STATUS_REVOKED.into(),
            Substitution::ReceivedAt => record.received_at = MessageField::some(pb::UnixTimestamp { seconds: 2 }),
            Substitution::Encryption => record.encrypted_payload = MessageField::none(),
            Substitution::ExactIssuerExpiry => record.issuer_valid_until = MessageField::some(pb::UnixTimestamp { seconds: 1_000 }),
            Substitution::AdmissionOutlivesIssuerExpiry => record.issuer_valid_until = MessageField::some(pb::UnixTimestamp { seconds: 200 }),
            Substitution::IssuerExpiryAtReceipt => record.issuer_valid_until = context.verified_at.clone(),
            Substitution::MissingContext | Substitution::MissingRecord | Substitution::MissingDeadline
                | Substitution::ExpiredDecision | Substitution::ExpiresDuringVerification => {},
        }
        let valid_until = match self.substitute {
            Substitution::MissingDeadline => MessageField::none(),
            Substitution::ExpiredDecision => context.verified_at.clone(),
            Substitution::ExpiresDuringVerification => {
                MessageField::some(pb::UnixTimestamp { seconds: 21 })
            }
            _ => MessageField::some(pb::UnixTimestamp { seconds: 500 }),
        };
        Ok(pb::CredentialImportReceipt {
            valid_until,
            context: if matches!(self.substitute, Substitution::MissingContext) {
                MessageField::none()
            } else {
                MessageField::some(context)
            },
            record: if matches!(self.substitute, Substitution::MissingRecord) {
                MessageField::none()
            } else {
                MessageField::some(record)
            },
        })
    }
}
fn input() -> pb::ImportCredentialRequest {
    pb::ImportCredentialRequest {
        wallet_instance_id: "wallet-unit-1".into(), credential_id: "imported-1".into(),
        issuer_id: "issuer-1".into(), signed_issuer: "https://issuer.example".into(),
        holder_key_handle_id: "holder-key-1".into(),
        format: openid4vci_proto::generated::proto::reallyme::openid4vci::v1::CredentialFormat::CREDENTIAL_FORMAT_DC_SD_JWT.into(),
        material: Some(pb::import_credential_request::Material::EncodedCredential(vec![1,2,3].into())),
    }
}
fn setup(
    substitute: Substitution,
    reject: bool,
) -> Result<(WalletCoreRuntime<MemoryBackend>, Arc<AtomicUsize>), TestError> {
    let mut backend = active_backend()?;
    backend.trusted_now_seconds = Some(20);
    let calls = Arc::new(AtomicUsize::new(0));
    let runtime = WalletCoreRuntime::new(backend).with_credential_import_verifier(Verifier {
        calls: Arc::clone(&calls),
        substitute,
        reject,
    });
    Ok((runtime, calls))
}
fn reason(response: &pb::WalletOperationResponse) -> Option<pb::RuntimeErrorReason> {
    let pb::wallet_operation_response::Outcome::Error(error) = response.outcome.as_ref()? else {
        return None;
    };
    let pb::wallet_error::Detail::Runtime(reason) = error.wallet.as_option()?.detail.as_ref()?
    else {
        return None;
    };
    reason.as_known()
}
fn success(response: &pb::WalletOperationResponse) -> bool {
    matches!(response.outcome.as_ref(), Some(pb::wallet_operation_response::Outcome::Result(result))
        if matches!(result.result.as_ref(), Some(pb::wallet_operation_result::Result::ImportCredential(record)) if record.credential_id == "imported-1"))
}

#[test]
fn verified_import_is_atomic_create_and_replays_across_restart() -> Result<(), TestError> {
    let (mut runtime, calls) = setup(Substitution::None, false)?;
    let request = mutating_operation_request(input().into());
    let encoded =
        super::encode_wallet_operation_request(&request).map_err(|_| TestError::OperationCodec)?;
    let encoded_response = runtime
        .execute_wallet_operation_v1(&encoded)
        .map_err(|_| TestError::OperationCodec)?;
    let response = super::decode_wallet_operation_response(&encoded_response)
        .map_err(|_| TestError::OperationCodec)?;
    assert!(success(&response));
    assert_eq!(runtime.backend().credential_create_count, 1);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let mut backend = runtime.into_backend();
    backend
        .credential_revisions
        .insert("imported-1".into(), RecordRevision::new(2));
    let mut restarted = WalletCoreRuntime::new(backend).with_credential_import_verifier(Verifier {
        calls: Arc::clone(&calls),
        substitute: Substitution::None,
        reject: true,
    });
    let replay = restarted
        .execute_wallet_operation_v1(&encoded)
        .map_err(|_| TestError::OperationCodec)?;
    assert!(replay.as_slice() == encoded_response.as_slice());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let Some(JournalEntry::Complete { response, .. }) = restarted.backend().journal.values().next()
    else {
        return Err(TestError::OperationCodec);
    };
    let recorded =
        decode_operation_replay_record(response).map_err(|_| TestError::OperationCodec)?;
    let (id, original_revision) =
        committed_import_binding(&recorded).map_err(|_| TestError::OperationCodec)?;
    assert_eq!(id.as_str(), "imported-1");
    assert_eq!(original_revision.value(), 1);
    let mut conflict = request;
    if let Some(pb::wallet_operation_request::Operation::ImportCredential(input)) =
        conflict.operation.as_mut()
    {
        input.material = Some(pb::import_credential_request::Material::EncodedCredential(
            vec![4].into(),
        ));
    }
    let conflict =
        super::encode_wallet_operation_request(&conflict).map_err(|_| TestError::OperationCodec)?;
    let rejected = restarted
        .execute_wallet_operation_v1(&conflict)
        .map_err(|_| TestError::OperationCodec)?;
    let rejected = super::decode_wallet_operation_response(&rejected)
        .map_err(|_| TestError::OperationCodec)?;
    assert_eq!(
        reason(&rejected),
        Some(pb::RuntimeErrorReason::RUNTIME_ERROR_REASON_IDEMPOTENCY_CONFLICT)
    );
    assert_eq!(restarted.backend().credential_create_count, 1);
    Ok(())
}

#[test]
fn every_receipt_binding_is_required_before_persistence() -> Result<(), TestError> {
    for substitution in [
        Substitution::Wallet,
        Substitution::Digest,
        Substitution::Time,
        Substitution::Id,
        Substitution::Issuer,
        Substitution::SignedIssuer,
        Substitution::Holder,
        Substitution::Format,
        Substitution::Status,
        Substitution::ReceivedAt,
        Substitution::Encryption,
        Substitution::MissingContext,
        Substitution::MissingRecord,
        Substitution::MissingDeadline,
        Substitution::ExpiredDecision,
    ] {
        let (mut runtime, calls) = setup(substitution, false)?;
        assert!(
            reason(&runtime.execute_operation(mutating_operation_request(input().into())))
                .is_some()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(runtime.backend().credential_create_count, 0);
        assert!(runtime.backend().credentials.is_empty());
    }
    Ok(())
}

#[test]
fn import_persists_exact_issuer_expiry_separately_from_the_admission_deadline(
) -> Result<(), TestError> {
    use reallyme_wallet_proto_codec::{
        decode::decode_credential_record, encode::encode_credential_record,
    };

    for (scenario, expected) in [
        (Substitution::None, None),
        (Substitution::ExactIssuerExpiry, Some(1_000)),
    ] {
        let (mut runtime, _) = setup(scenario, false)?;
        assert!(success(
            &runtime.execute_operation(mutating_operation_request(input().into()))
        ));
        let record = runtime
            .backend()
            .credentials
            .get("imported-1")
            .ok_or(TestError::MissingResponseField)?;
        assert_eq!(
            record
                .issuer_valid_until()
                .map(wallet::UnixTimestamp::as_seconds),
            expected
        );
        let bytes = encode_credential_record(record).map_err(|_| TestError::OperationCodec)?;
        let opened = decode_credential_record(&bytes).map_err(|_| TestError::OperationCodec)?;
        assert_eq!(
            opened
                .issuer_valid_until()
                .map(wallet::UnixTimestamp::as_seconds),
            expected
        );
    }
    for scenario in [
        Substitution::AdmissionOutlivesIssuerExpiry,
        Substitution::IssuerExpiryAtReceipt,
    ] {
        let (mut runtime, _) = setup(scenario, false)?;
        let response = runtime.execute_operation(mutating_operation_request(input().into()));
        assert_eq!(
            reason(&response),
            Some(pb::RuntimeErrorReason::RUNTIME_ERROR_REASON_INVALID_REQUEST)
        );
        assert!(runtime.backend().credentials.is_empty());
        assert_eq!(runtime.backend().credential_create_count, 0);
    }
    Ok(())
}

#[test]
fn unsupported_or_rejected_verification_never_writes() -> Result<(), TestError> {
    let (mut runtime, _) = setup(Substitution::None, true)?;
    assert_eq!(
        reason(&runtime.execute_operation(mutating_operation_request(input().into()))),
        Some(pb::RuntimeErrorReason::RUNTIME_ERROR_REASON_CREDENTIAL_STORE_REJECTED)
    );
    assert!(runtime.backend().credentials.is_empty());
    let mut unconfigured = WalletCoreRuntime::new(runtime.into_backend());
    assert_eq!(
        reason(&unconfigured.execute_operation(mutating_operation_request(input().into()))),
        Some(pb::RuntimeErrorReason::RUNTIME_ERROR_REASON_PROVIDER_CAPABILITY_UNSUPPORTED)
    );
    Ok(())
}

#[test]
fn duplicate_id_never_overwrites_verified_record() -> Result<(), TestError> {
    let (mut runtime, _) = setup(Substitution::None, false)?;
    assert!(success(
        &runtime.execute_operation(mutating_operation_request(input().into()))
    ));
    let mut duplicate = mutating_operation_request(input().into());
    duplicate.idempotency_key = vec![0xB6; 32].into();
    assert_eq!(
        reason(&runtime.execute_operation(duplicate)),
        Some(pb::RuntimeErrorReason::RUNTIME_ERROR_REASON_CREDENTIAL_ALREADY_EXISTS)
    );
    assert_eq!(runtime.backend().credential_create_count, 1);
    Ok(())
}

#[test]
fn stale_or_rolled_back_clock_cannot_commit_a_receipt() -> Result<(), TestError> {
    for after in [19, 141] {
        let (mut runtime, _) = setup(Substitution::None, false)?;
        runtime.backend_mut().trusted_now_after_first = Some(after);
        assert_eq!(
            reason(&runtime.execute_operation(mutating_operation_request(input().into()))),
            Some(pb::RuntimeErrorReason::RUNTIME_ERROR_REASON_RECORD_CLOCK_SKEW)
        );
        assert!(runtime.backend().credentials.is_empty());
    }
    Ok(())
}

#[test]
fn invalid_inputs_and_wrong_wallet_do_not_allocate_journal_entries() -> Result<(), TestError> {
    for variant in 0..8 {
        let (mut runtime, calls) = setup(Substitution::None, false)?;
        let mut input = input();
        match variant {
            0 => input.wallet_instance_id = "other-wallet".into(),
            1 => input.credential_id.clear(),
            2 => input.issuer_id.clear(),
            3 => input.signed_issuer.clear(),
            4 => input.holder_key_handle_id.clear(),
            5 => input.format = buffa::EnumValue::from(999),
            6 => input.material = None,
            _ => {
                input.material = Some(pb::import_credential_request::Material::EncodedCredential(
                    Vec::new().into(),
                ))
            }
        }
        assert!(
            reason(&runtime.execute_operation(mutating_operation_request(input.into()))).is_some()
        );
        assert!(runtime.backend().journal.is_empty());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
    Ok(())
}

#[test]
fn lifecycle_is_checked_before_replay_and_again_after_verification() -> Result<(), TestError> {
    let (mut runtime, calls) = setup(Substitution::None, false)?;
    runtime.backend_mut().deny_authorization_after_first = true;
    assert_eq!(
        reason(&runtime.execute_operation(mutating_operation_request(input().into()))),
        Some(pb::RuntimeErrorReason::RUNTIME_ERROR_REASON_LIFECYCLE_POLICY_DENIED)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(runtime.backend().credentials.is_empty());
    let (mut runtime, calls) = setup(Substitution::None, false)?;
    let request = mutating_operation_request(input().into());
    assert!(success(&runtime.execute_operation(request.clone())));
    super::transition_backend(
        runtime.backend_mut(),
        super::lifecycle::WalletLifecycleEvent::Suspend,
        super::lifecycle::WalletLifecycleEvidenceKind::Suspension,
        21,
    )?;
    assert_eq!(
        reason(&runtime.execute_operation(request)),
        Some(pb::RuntimeErrorReason::RUNTIME_ERROR_REASON_LIFECYCLE_POLICY_DENIED)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn missing_clock_and_oversized_input_never_reach_verifier() -> Result<(), TestError> {
    let (mut runtime, calls) = setup(Substitution::None, false)?;
    runtime.backend_mut().trusted_now_seconds = Some(-1);
    assert_eq!(
        reason(&runtime.execute_operation(mutating_operation_request(input().into()))),
        Some(pb::RuntimeErrorReason::RUNTIME_ERROR_REASON_TRUSTED_CLOCK_UNAVAILABLE)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let (mut runtime, calls) = setup(Substitution::None, false)?;
    let mut oversized = input();
    oversized.material = Some(pb::import_credential_request::Material::EncodedCredential(
        vec![1; super::MAX_WALLET_PROTO_MESSAGE_BYTES].into(),
    ));
    assert!(
        reason(&runtime.execute_operation(mutating_operation_request(oversized.into()))).is_some()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(runtime.backend().journal.is_empty());
    Ok(())
}

#[test]
fn verification_boundary_accepts_the_freshness_limit() -> Result<(), TestError> {
    let (mut runtime, _) = setup(Substitution::None, false)?;
    runtime.backend_mut().trusted_now_after_first = Some(140);
    assert!(success(
        &runtime.execute_operation(mutating_operation_request(input().into()))
    ));
    Ok(())
}

#[test]
fn import_requires_a_nonzero_idempotency_key() -> Result<(), TestError> {
    for key in [Vec::new(), vec![0; 32], vec![1; 31]] {
        let (mut runtime, calls) = setup(Substitution::None, false)?;
        let mut request = mutating_operation_request(input().into());
        request.idempotency_key = key.into();
        assert!(reason(&runtime.execute_operation(request)).is_some());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(runtime.backend().journal.is_empty());
    }
    Ok(())
}

#[test]
fn crash_after_record_creation_leaves_import_reserved_and_cannot_repeat_verification(
) -> Result<(), TestError> {
    let (mut runtime, calls) = setup(Substitution::None, false)?;
    runtime.backend_mut().reject_journal_commit = true;
    let request = mutating_operation_request(input().into());
    assert_eq!(
        reason(&runtime.execute_operation(request.clone())),
        Some(pb::RuntimeErrorReason::RUNTIME_ERROR_REASON_IDEMPOTENCY_STORE_REJECTED)
    );
    assert_eq!(runtime.backend().credential_create_count, 1);
    let mut restarted = WalletCoreRuntime::new(runtime.into_backend())
        .with_credential_import_verifier(Verifier {
            calls: Arc::clone(&calls),
            substitute: Substitution::None,
            reject: false,
        });
    assert_eq!(
        reason(&restarted.execute_operation(request)),
        Some(pb::RuntimeErrorReason::RUNTIME_ERROR_REASON_OPERATION_IN_PROGRESS)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(restarted.backend().credential_create_count, 1);
    Ok(())
}

#[test]
fn receipt_expiry_is_enforced_at_the_exclusive_commit_deadline() -> Result<(), TestError> {
    for after in [20, 21, 22] {
        let (mut runtime, _) = setup(Substitution::ExpiresDuringVerification, false)?;
        runtime.backend_mut().trusted_now_after_first = Some(after);
        let response = runtime.execute_operation(mutating_operation_request(input().into()));
        if after == 20 {
            assert!(success(&response));
        } else {
            assert_eq!(
                reason(&response),
                Some(pb::RuntimeErrorReason::RUNTIME_ERROR_REASON_RECORD_CLOCK_SKEW)
            );
            assert!(runtime.backend().credentials.is_empty());
        }
    }
    Ok(())
}
