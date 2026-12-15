// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wire contracts for receiving an issued credential and presenting it after approval.

#![cfg(feature = "generated")]

use buffa::Message;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1::{
    present_credential_result, CommittedCredentialReference, CredentialImportReference,
    PresentCredentialRequest, PresentCredentialResult, ReceiveCredentialRequest,
    ReceiveCredentialResult, SignedPresentationRequestReference, WalletActionContinuationReference,
    WalletActionDeclined, WalletActionPending,
};

const RECONCILIATION_PENDING_TAG: u8 = 0x22;

#[test]
fn wallet_interaction_uses_the_pinned_protojson_field_names() -> Result<(), serde_json::Error> {
    let receive = ReceiveCredentialRequest {
        import_ref: CredentialImportReference {
            opaque: vec![0x21; 16].into(),
        }
        .into(),
        idempotency_key: vec![0x45; 32].into(),
        continuation_ref: Default::default(),
    };
    let wire = serde_json::to_value(&receive)?;
    assert!(wire.get("importRef").is_some());
    assert!(wire.get("idempotency_key").is_some());
    assert!(wire.get("idempotencyKey").is_none());
    assert_eq!(
        serde_json::from_value::<ReceiveCredentialRequest>(wire)?,
        receive
    );

    let present = PresentCredentialRequest {
        credential_ref: CommittedCredentialReference {
            opaque: vec![0x22; 16].into(),
        }
        .into(),
        request_ref: SignedPresentationRequestReference {
            opaque: vec![0x23; 16].into(),
        }
        .into(),
        idempotency_key: vec![0x46; 32].into(),
        continuation_ref: WalletActionContinuationReference {
            opaque: vec![0x24; 16].into(),
        }
        .into(),
    };
    let wire = serde_json::to_value(&present)?;
    assert!(wire.get("credentialRef").is_some());
    assert!(wire.get("requestRef").is_some());
    assert!(wire.get("continuationRef").is_some());
    assert!(wire.get("idempotency_key").is_some());
    assert!(wire.get("idempotencyKey").is_none());
    assert_eq!(
        serde_json::from_value::<PresentCredentialRequest>(wire)?,
        present
    );
    Ok(())
}

#[test]
fn authenticated_reconciliation_has_its_own_presentation_disposition(
) -> Result<(), buffa::DecodeError> {
    let pending = WalletActionPending {
        continuation_ref: WalletActionContinuationReference {
            opaque: vec![0x27; 16].into(),
        }
        .into(),
        expires_at: buffa_types::sensitive::Timestamp {
            seconds: 1_700_000_000,
            nanos: 0,
        }
        .into(),
    };
    let result = PresentCredentialResult {
        disposition: Some(
            present_credential_result::Disposition::DeliveryReconciliationPending(Box::new(
                pending,
            )),
        ),
    };
    let wire = result.encode_to_vec();
    assert_eq!(wire.first().copied(), Some(RECONCILIATION_PENDING_TAG));
    let decoded = PresentCredentialResult::decode_from_slice(&wire)?;
    assert_eq!(result, decoded);
    Ok(())
}

#[test]
fn generated_protojson_refuses_competing_dispositions() -> Result<(), serde_json::Error> {
    let committed = serde_json::to_value(CommittedCredentialReference {
        opaque: vec![0x25; 16].into(),
    })?;
    let declined = serde_json::to_value(WalletActionDeclined::default())?;
    let pending = serde_json::to_value(WalletActionPending::default())?;
    let receive = serde_json::json!({
        "importCommitted": committed,
        "approvalDeclined": declined,
    });
    let present = serde_json::json!({
        "approvalPending": pending,
        "deliveryReconciliationPending": pending,
    });
    assert!(serde_json::from_value::<ReceiveCredentialResult>(receive).is_err());
    assert!(serde_json::from_value::<PresentCredentialResult>(present).is_err());
    Ok(())
}
