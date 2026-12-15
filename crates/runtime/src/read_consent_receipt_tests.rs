// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use buffa::{EnumValue, Message};
use reallyme_wallet_lifecycle::{
    apply_wallet_lifecycle_event, ensure_wallet_operation_allowed, new_wallet_lifecycle,
    LifecycleError, WalletLifecycleEvent, WalletLifecycleEvidenceKind,
    WalletLifecycleEvidenceRecord, WalletLifecycleRecord, WalletOperation,
};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::{
    policy_records::{
        decode_get_consent_receipt_response, decode_verify_consent_receipt_response,
        encode_consent_receipt, encode_get_consent_receipt_request,
        encode_get_consent_receipt_request_dto, encode_verify_consent_receipt_request,
        encode_verify_consent_receipt_request_dto,
    },
    ProtoError, ProtoErrorReason, MAX_WALLET_PROTO_MESSAGE_BYTES,
};
use reallyme_wallet_storage::{
    AuthenticatedConsentReceipt, ConsentReceiptReadResult, WalletConsentReceiptReadTransaction,
};
use reallyme_wallet_types::{
    AttributeName, ConsentAction, ConsentActionKind, ConsentCapture, ConsentDecision,
    ConsentPolicyContext, ConsentReceipt, ConsentReceiptLookup, ConsentRetention, ConsentScope,
    DisclosurePolicyDecision, ReaderSessionBinding, UnixTimestamp, WalletTypesError,
};
use thiserror::Error;

use super::{
    execute_get_consent_receipt_v1, execute_verify_consent_receipt_v1, NonEmptyIdentifier, Reason,
    WalletConsentReceiptReadStore,
};
use pb::get_consent_receipt_response::Outcome;
use pb::verify_consent_receipt_response::Outcome as Verification;

const WALLET: &str = "wallet-unit-1";
const NAMESPACE: &str = "client-sha256:requester-fixture";
const PARTY: &str = "https://verifier.example";
const NONCE: &str = "nonce-fixture";
const DIGEST: [u8; 32] = [7; 32];

#[derive(Debug, Error)]
enum TestError {
    #[error("types")]
    Types(#[from] WalletTypesError),
    #[error("lifecycle")]
    Lifecycle(#[from] LifecycleError),
    #[error("protobuf")]
    Proto(#[from] ProtoError),
    #[error("missing fixture")]
    Fixture,
}

fn id(value: &str) -> Result<NonEmptyIdentifier, WalletTypesError> {
    NonEmptyIdentifier::try_from(value)
}

fn lookup() -> Result<ConsentReceiptLookup, TestError> {
    Ok(ConsentReceiptLookup {
        claim_namespace: id(NAMESPACE)?,
        relying_party_id: id(PARTY)?,
        request_nonce: id(NONCE)?,
        request_digest: DIGEST,
    })
}

fn receipt() -> Result<ConsentReceipt, TestError> {
    let scope = ConsentScope {
        attributes: vec![AttributeName::new("age".into())?],
    };
    Ok(ConsentReceipt {
        capture: ConsentCapture {
            relying_party_id: id(PARTY)?,
            requested_scope: scope.clone(),
            selected_action: ConsentAction {
                kind: ConsentActionKind::Disclose,
                scope,
                derivation_id: None,
                derivation_inputs: Vec::new(),
            },
            request_nonce: id(NONCE)?,
            request_digest: DIGEST,
            policy_decision: DisclosurePolicyDecision::Allowed,
            user_decision: ConsentDecision::Approved,
            captured_at: UnixTimestamp::from_seconds(3)?,
        },
        policy: None,
        reader: None,
    })
}

fn transition(
    record: WalletLifecycleRecord,
    event: WalletLifecycleEvent,
    kind: WalletLifecycleEvidenceKind,
    at: i64,
) -> Result<WalletLifecycleRecord, TestError> {
    let occurred_at = UnixTimestamp::from_seconds(at)?;
    let evidence = WalletLifecycleEvidenceRecord {
        id: id(&format!("fixture-evidence-{at}"))?,
        wallet_instance_id: record.wallet_instance_id().clone(),
        event,
        kind,
        occurred_at,
        authority_id: id("fixture-authority")?,
        evidence_ref: id("fixture-reference")?,
        evidence_digest: vec![1],
    };
    Ok(apply_wallet_lifecycle_event(
        record,
        event,
        occurred_at,
        Some(&evidence),
    )?)
}

struct Store {
    lifecycle: WalletLifecycleRecord,
    row: Option<AuthenticatedConsentReceipt>,
    calls: Vec<&'static str>,
    authorization: ConsentReceiptReadResult<()>,
    release: ConsentReceiptReadResult<()>,
}

impl Store {
    fn new() -> Result<Self, TestError> {
        let lifecycle = new_wallet_lifecycle(id(WALLET)?, UnixTimestamp::from_seconds(1)?);
        let lifecycle = transition(
            lifecycle,
            WalletLifecycleEvent::BeginProvisioning,
            WalletLifecycleEvidenceKind::Provisioning,
            2,
        )?;
        let lifecycle = transition(
            lifecycle,
            WalletLifecycleEvent::CompleteProvisioning,
            WalletLifecycleEvidenceKind::Provisioning,
            3,
        )?;
        Ok(Self {
            lifecycle,
            row: Some(AuthenticatedConsentReceipt {
                wallet_instance_id: id(WALLET)?,
                claim_namespace: id(NAMESPACE)?,
                receipt: receipt()?,
            }),
            calls: Vec::new(),
            authorization: Ok(()),
            release: Ok(()),
        })
    }
}

impl WalletConsentReceiptReadStore for Store {
    fn transact_receipt_read<T>(
        &mut self,
        wallet: &NonEmptyIdentifier,
        lookup: &ConsentReceiptLookup,
        read: impl FnOnce(&mut dyn WalletConsentReceiptReadTransaction) -> ConsentReceiptReadResult<T>,
    ) -> ConsentReceiptReadResult<T> {
        assert_eq!(wallet.as_str(), WALLET);
        assert_eq!(lookup.claim_namespace.as_str(), NAMESPACE);
        assert_eq!(lookup.relying_party_id.as_str(), PARTY);
        assert_eq!(lookup.request_nonce.as_str(), NONCE);
        assert_eq!(lookup.request_digest, DIGEST);
        self.calls.push("begin");
        let result = read(self)?;
        self.calls.push("release");
        self.release?;
        Ok(result)
    }
}

impl WalletConsentReceiptReadTransaction for Store {
    fn wallet_lifecycle(&mut self) -> ConsentReceiptReadResult<WalletLifecycleRecord> {
        self.calls.push("lifecycle");
        Ok(self.lifecycle.clone())
    }

    fn authorize_receipt_read(&mut self) -> ConsentReceiptReadResult<()> {
        self.calls.push("authorize");
        self.authorization
    }

    fn read_receipt(&mut self) -> ConsentReceiptReadResult<Option<AuthenticatedConsentReceipt>> {
        self.calls.push("read");
        Ok(self.row.as_ref().map(|row| AuthenticatedConsentReceipt {
            wallet_instance_id: row.wallet_instance_id.clone(),
            claim_namespace: row.claim_namespace.clone(),
            receipt: row.receipt.clone(),
        }))
    }
}

fn run(store: &mut Store) -> Result<pb::GetConsentReceiptResponse, TestError> {
    let wire = encode_get_consent_receipt_request(&lookup()?)?;
    let response = execute_get_consent_receipt_v1(&id(WALLET)?, store, &wire)?;
    Ok(decode_get_consent_receipt_response(&response)?)
}

fn assert_error(
    response: &pb::GetConsentReceiptResponse,
    expected: pb::ConsentReceiptReadErrorReason,
) {
    assert!(
        matches!(response.outcome.as_ref(), Some(Outcome::Error(reason)) if reason.as_known() == Some(expected))
    );
}

#[test]
fn suspended_wallet_can_inspect_an_authentic_receipt_without_granting_signing(
) -> Result<(), TestError> {
    let mut store = Store::new()?;
    store.lifecycle = transition(
        store.lifecycle,
        WalletLifecycleEvent::Suspend,
        WalletLifecycleEvidenceKind::Suspension,
        4,
    )?;
    let response = run(&mut store)?;
    let Some(Outcome::Receipt(stored)) = response.outcome.as_ref() else {
        return Err(TestError::Fixture);
    };
    assert_eq!(
        stored.encode_to_vec(),
        encode_consent_receipt(&receipt()?)?.as_slice()
    );
    assert_eq!(
        store.calls,
        ["begin", "lifecycle", "authorize", "read", "release"]
    );
    assert!(
        ensure_wallet_operation_allowed(&store.lifecycle, WalletOperation::SignWithWalletKey)
            .is_err()
    );
    assert_eq!(run(&mut store)?, response);
    Ok(())
}

#[test]
fn consent_receipt_read_requires_current_authority_and_lifecycle_through_release(
) -> Result<(), TestError> {
    let mut store = Store::new()?;
    store.authorization = Err(Reason::Denied.into());
    assert_error(&run(&mut store)?, pb::ConsentReceiptReadErrorReason::Denied);
    assert_eq!(store.calls, ["begin", "lifecycle", "authorize"]);

    let mut store = Store::new()?;
    store.lifecycle = transition(
        store.lifecycle,
        WalletLifecycleEvent::BeginDeletion,
        WalletLifecycleEvidenceKind::Deletion,
        4,
    )?;
    assert_error(&run(&mut store)?, pb::ConsentReceiptReadErrorReason::Denied);
    assert_eq!(store.calls, ["begin", "lifecycle"]);

    let mut store = Store::new()?;
    store.release = Err(Reason::Denied.into());
    assert_error(&run(&mut store)?, pb::ConsentReceiptReadErrorReason::Denied);
    assert_eq!(
        store.calls,
        ["begin", "lifecycle", "authorize", "read", "release"]
    );
    Ok(())
}

#[test]
fn consent_receipt_read_rejects_wallet_and_request_substitution() -> Result<(), TestError> {
    let mut store = Store::new()?;
    store.lifecycle = new_wallet_lifecycle(id("another-wallet")?, UnixTimestamp::from_seconds(1)?);
    assert_error(
        &run(&mut store)?,
        pb::ConsentReceiptReadErrorReason::BindingMismatch,
    );
    assert_eq!(store.calls, ["begin", "lifecycle"]);

    for (index, value) in [
        "another-wallet",
        "another-client",
        "another-party",
        "another-nonce",
    ]
    .into_iter()
    .enumerate()
    {
        let mut store = Store::new()?;
        let row = store.row.as_mut().ok_or(TestError::Fixture)?;
        let targets = [
            &mut row.wallet_instance_id,
            &mut row.claim_namespace,
            &mut row.receipt.capture.relying_party_id,
            &mut row.receipt.capture.request_nonce,
        ];
        *targets.into_iter().nth(index).ok_or(TestError::Fixture)? = id(value)?;
        assert_error(
            &run(&mut store)?,
            pb::ConsentReceiptReadErrorReason::BindingMismatch,
        );
    }
    let mut store = Store::new()?;
    store
        .row
        .as_mut()
        .ok_or(TestError::Fixture)?
        .receipt
        .capture
        .request_digest = [8; 32];
    assert_error(
        &run(&mut store)?,
        pb::ConsentReceiptReadErrorReason::BindingMismatch,
    );
    Ok(())
}

#[test]
fn consent_receipt_read_distinguishes_missing_and_invalid_protected_records(
) -> Result<(), TestError> {
    let mut store = Store::new()?;
    store.row = None;
    assert_error(
        &run(&mut store)?,
        pb::ConsentReceiptReadErrorReason::NotFound,
    );
    let mut store = Store::new()?;
    store
        .row
        .as_mut()
        .ok_or(TestError::Fixture)?
        .receipt
        .capture
        .selected_action
        .derivation_id = Some(id("incompatible-action")?);
    assert_error(
        &run(&mut store)?,
        pb::ConsentReceiptReadErrorReason::Unavailable,
    );
    Ok(())
}

#[test]
fn consent_receipt_read_rejects_invalid_requests_and_outcomes() -> Result<(), TestError> {
    let mut store = Store::new()?;
    let mut request = pb::GetConsentReceiptRequest {
        claim_namespace: NAMESPACE.into(),
        relying_party_id: PARTY.into(),
        request_nonce: NONCE.into(),
        request_digest: Default::default(),
    };
    for digest in [vec![], vec![7; 31], vec![0; 32], vec![7; 33], vec![7; 833]] {
        request.request_digest = digest.into();
        let reply =
            execute_get_consent_receipt_v1(&id(WALLET)?, &mut store, &request.encode_to_vec())?;
        assert_error(
            &decode_get_consent_receipt_response(&reply)?,
            pb::ConsentReceiptReadErrorReason::InvalidRequest,
        );
    }
    request.request_digest = DIGEST.to_vec().into();
    request.request_nonce = "../nonce".into();
    let reply = execute_get_consent_receipt_v1(&id(WALLET)?, &mut store, &request.encode_to_vec())?;
    assert_error(
        &decode_get_consent_receipt_response(&reply)?,
        pb::ConsentReceiptReadErrorReason::InvalidRequest,
    );
    assert!(store.calls.is_empty());

    for outcome in [
        None,
        Some(Outcome::Error(
            pb::ConsentReceiptReadErrorReason::Unspecified.into(),
        )),
        Some(Outcome::Error(EnumValue::Unknown(i32::MAX))),
        Some(pb::ConsentReceipt::default().into()),
    ] {
        let wire = pb::GetConsentReceiptResponse { outcome }.encode_to_vec();
        assert!(
            matches!(decode_get_consent_receipt_response(&wire), Err(error) if error.reason == ProtoErrorReason::InvalidDto)
        );
    }
    Ok(())
}

#[test]
fn consent_receipt_read_failure_has_stable_protobuf_wire_bytes() -> Result<(), TestError> {
    let mut store = Store::new()?;
    store.authorization = Err(Reason::Denied.into());
    let request = encode_get_consent_receipt_request(&lookup()?)?;
    let response = execute_get_consent_receipt_v1(&id(WALLET)?, &mut store, &request)?;
    // Field 2 carries the stable typed reason without any receipt fields.
    assert_eq!(response.as_slice(), b"\x10\x02");
    Ok(())
}

fn verify(store: &mut Store, candidate: &ConsentReceipt) -> Result<Verification, TestError> {
    let request = encode_verify_consent_receipt_request(&lookup()?, candidate)?;
    let reply = execute_verify_consent_receipt_v1(&id(WALLET)?, store, &request)?;
    decode_verify_consent_receipt_response(&reply)?
        .outcome
        .take()
        .ok_or(TestError::Fixture)
}

#[test]
fn consent_receipt_verification_compares_complete_historical_evidence() -> Result<(), TestError> {
    let mut candidate = receipt()?;
    candidate.policy = Some(ConsentPolicyContext {
        purpose: id("eligibility")?,
        retention: ConsentRetention::NoRetention,
        policies: Vec::new(),
        transaction_digest: [2; 32],
    });
    candidate.reader = Some(ReaderSessionBinding {
        reader_id: id(PARTY)?,
        certificate_digest: [1; 32],
        session_digest: [2; 32],
        request_digest: [3; 32],
        authenticated_at: UnixTimestamp::from_seconds(2)?,
        valid_until: UnixTimestamp::from_seconds(4)?,
    });
    let mut store = Store::new()?;
    store.row.as_mut().ok_or(TestError::Fixture)?.receipt = candidate.clone();
    let wire = encode_verify_consent_receipt_request(&lookup()?, &candidate)?;
    let reply = execute_verify_consent_receipt_v1(&id(WALLET)?, &mut store, &wire)?;
    assert_eq!(reply.as_slice(), b"\x08\x01");
    assert_eq!(
        decode_verify_consent_receipt_response(&reply)?.outcome,
        Some(Verification::Matches(true))
    );
    assert_eq!(
        store.calls,
        ["begin", "lifecycle", "authorize", "read", "release"]
    );

    let mut changed_reader = candidate.clone();
    changed_reader
        .reader
        .as_mut()
        .ok_or(TestError::Fixture)?
        .session_digest = [4; 32];
    assert_eq!(
        verify(&mut store, &changed_reader)?,
        Verification::Matches(false)
    );
    let mut changed_policy = candidate.clone();
    changed_policy.policy = None;
    assert_eq!(
        verify(&mut store, &changed_policy)?,
        Verification::Matches(false)
    );
    candidate.capture.user_decision = ConsentDecision::Rejected;
    let wire = encode_verify_consent_receipt_request(&lookup()?, &candidate)?;
    let reply = execute_verify_consent_receipt_v1(&id(WALLET)?, &mut store, &wire)?;
    assert_eq!(reply.as_slice(), b"\x08\x00");
    assert_eq!(
        decode_verify_consent_receipt_response(&reply)?.outcome,
        Some(Verification::Matches(false))
    );
    Ok(())
}

#[test]
fn consent_receipt_verification_rejects_wrong_binding_and_requires_authorized_release(
) -> Result<(), TestError> {
    let mut store = Store::new()?;
    let mut candidate = receipt()?;
    candidate.capture.request_digest = [8; 32];
    let reason = |error: pb::ConsentReceiptReadErrorReason| Verification::Error(error.into());
    assert_eq!(
        verify(&mut store, &candidate)?,
        reason(pb::ConsentReceiptReadErrorReason::BindingMismatch)
    );

    let mut store = Store::new()?;
    store
        .row
        .as_mut()
        .ok_or(TestError::Fixture)?
        .wallet_instance_id = id("wrong-wallet")?;
    assert_eq!(
        verify(&mut store, &receipt()?)?,
        reason(pb::ConsentReceiptReadErrorReason::BindingMismatch)
    );

    let mut store = Store::new()?;
    store.authorization = Err(Reason::Denied.into());
    assert_eq!(
        verify(&mut store, &candidate)?,
        reason(pb::ConsentReceiptReadErrorReason::Denied)
    );
    assert_eq!(store.calls, ["begin", "lifecycle", "authorize"]);

    let mut store = Store::new()?;
    store.release = Err(Reason::Denied.into());
    assert_eq!(
        verify(&mut store, &receipt()?)?,
        reason(pb::ConsentReceiptReadErrorReason::Denied)
    );
    assert_eq!(
        store.calls,
        ["begin", "lifecycle", "authorize", "read", "release"]
    );

    let mut store = Store::new()?;
    store.row = None;
    store.release = Err(Reason::Denied.into());
    assert_eq!(
        verify(&mut store, &receipt()?)?,
        reason(pb::ConsentReceiptReadErrorReason::Denied)
    );
    assert_eq!(
        store.calls,
        ["begin", "lifecycle", "authorize", "read", "release"]
    );
    Ok(())
}

#[test]
fn consent_receipt_verification_rejects_invalid_candidates_before_reading() -> Result<(), TestError>
{
    let mut store = Store::new()?;
    let mut request = pb::VerifyConsentReceiptRequest {
        lookup: Some(lookup_dto()).into(),
        candidate: Default::default(),
    };
    let missing_candidate = request.encode_to_vec();
    request.candidate = Some(pb::ConsentReceipt::default()).into();
    let invalid_candidate = request.encode_to_vec();
    let mut unknown = encode_verify_consent_receipt_request(&lookup()?, &receipt()?)?;
    unknown.extend_from_slice(b"\x18\x01");
    let oversized = vec![0; MAX_WALLET_PROTO_MESSAGE_BYTES + 1];
    for malformed in [
        &b"\x12"[..],
        &missing_candidate,
        &invalid_candidate,
        &unknown,
        &oversized,
    ] {
        let reply = execute_verify_consent_receipt_v1(&id(WALLET)?, &mut store, malformed)?;
        assert_eq!(
            decode_verify_consent_receipt_response(&reply)?.outcome,
            Some(Verification::Error(
                pb::ConsentReceiptReadErrorReason::InvalidRequest.into()
            ))
        );
    }
    assert!(store.calls.is_empty());
    for invalid_outcome in [&b""[..], b"\x10\x00", b"\x10\x7f", b"\x12\x01\x00"] {
        assert!(decode_verify_consent_receipt_response(invalid_outcome).is_err());
    }
    Ok(())
}

fn lookup_dto() -> pb::GetConsentReceiptRequest {
    pb::GetConsentReceiptRequest {
        claim_namespace: NAMESPACE.into(),
        relying_party_id: PARTY.into(),
        request_nonce: NONCE.into(),
        request_digest: DIGEST.to_vec().into(),
    }
}

#[test]
fn consent_receipt_dto_encoders_preserve_wire_and_validate_input() -> Result<(), TestError> {
    let mut lookup_message = lookup_dto();
    assert_eq!(
        *encode_get_consent_receipt_request_dto(&lookup_message)?,
        *encode_get_consent_receipt_request(&lookup()?)?
    );
    lookup_message.request_digest = vec![0; DIGEST.len()].into();
    assert!(
        matches!(encode_get_consent_receipt_request_dto(&lookup_message), Err(error) if error.reason == ProtoErrorReason::InvalidDto)
    );

    let mut store = Store::new()?;
    let response = run(&mut store)?;
    let Some(Outcome::Receipt(stored)) = response.outcome.as_ref() else {
        return Err(TestError::Fixture);
    };
    let mut request = pb::VerifyConsentReceiptRequest {
        lookup: Some(lookup_dto()).into(),
        candidate: Some(stored.as_ref().clone()).into(),
    };
    assert_eq!(
        *encode_verify_consent_receipt_request_dto(&request)?,
        *encode_verify_consent_receipt_request(&lookup()?, &receipt()?)?
    );
    request.lookup = Some(lookup_message).into();
    assert!(
        matches!(encode_verify_consent_receipt_request_dto(&request), Err(error) if error.reason == ProtoErrorReason::InvalidDto)
    );
    request.lookup = Some(lookup_dto()).into();
    request.candidate = Some(pb::ConsentReceipt::default()).into();
    assert!(
        matches!(encode_verify_consent_receipt_request_dto(&request), Err(error) if error.reason == ProtoErrorReason::InvalidDto)
    );
    Ok(())
}
