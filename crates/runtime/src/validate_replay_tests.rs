// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;

use super::replay_answers_operation;
use crate::{runtime_error_envelope, RuntimeErrorReason};

fn result_response(result: pb::wallet_operation_result::Result) -> pb::WalletOperationResponse {
    pb::WalletOperationResponse {
        outcome: pb::wallet_operation_response::Outcome::Result(Box::new(
            pb::WalletOperationResult {
                result: Some(result),
            },
        ))
        .into(),
    }
}

fn delete_request() -> pb::wallet_operation_request::Operation {
    pb::DeleteCredentialRecordRequest::default().into()
}

#[test]
fn replay_releases_the_matching_result_variant() {
    let response = result_response(pb::DeleteCredentialRecordResponse::default().into());
    assert!(replay_answers_operation(&delete_request(), &response));
}

#[test]
fn replay_releases_a_stored_error() {
    let response = pb::WalletOperationResponse {
        outcome: pb::wallet_operation_response::Outcome::Error(Box::new(runtime_error_envelope(
            RuntimeErrorReason::CredentialRevisionConflict,
        )))
        .into(),
    };
    assert!(replay_answers_operation(&delete_request(), &response));
}

#[test]
fn replay_rejects_a_result_for_another_operation() {
    let response = result_response(pb::GetCredentialRecordResponse::default().into());
    assert!(!replay_answers_operation(&delete_request(), &response));
}

#[test]
fn replay_rejects_an_empty_outcome() {
    let response = pb::WalletOperationResponse::default();
    assert!(!replay_answers_operation(&delete_request(), &response));
}

#[test]
fn replay_never_releases_a_successful_copy_claim() {
    let request: pb::wallet_operation_request::Operation =
        pb::ClaimPresentationCopyRequest::default().into();
    let response = result_response(pb::ClaimPresentationCopyResponse::default().into());
    assert!(!replay_answers_operation(&request, &response));
}

#[test]
fn replay_import_cannot_substitute_the_credential_identifier() {
    let mut import = pb::ImportCredentialRequest::default();
    import.credential_id = "intended-record".into();
    let request = import.into();
    for id in ["intended-record", "other-record"] {
        let result = result_response(
            pb::ImportCredentialResponse {
                credential_id: id.into(),
            }
            .into(),
        );
        assert_eq!(
            replay_answers_operation(&request, &result),
            id == "intended-record"
        );
    }
}

#[test]
fn lifecycle_replay_cannot_substitute_the_wallet_unit() {
    const WALLET: &str = "wallet-unit-1";
    let record = |id: &str| {
        let mut record = pb::WalletLifecycleRecord::default();
        record.wallet_instance_id = id.to_owned().into();
        record
    };
    let create = pb::PutWalletLifecycleRecordRequest {
        record: record(WALLET).into(),
    }
    .into();
    let read = pb::GetWalletLifecycleRecordRequest {
        wallet_instance_id: WALLET.into(),
    }
    .into();
    let mut event = pb::ApplyWalletLifecycleEventRequest::default();
    event.wallet_instance_id = WALLET.into();
    let apply = event.into();
    for id in [WALLET, "wallet-unit-2", ""] {
        let create_result = result_response(
            pb::PutWalletLifecycleRecordResponse {
                wallet_instance_id: id.into(),
            }
            .into(),
        );
        let read_result = result_response(
            pb::GetWalletLifecycleRecordResponse {
                record: record(id).into(),
            }
            .into(),
        );
        let apply_result = result_response(
            pb::ApplyWalletLifecycleEventResponse {
                record: record(id).into(),
            }
            .into(),
        );
        for (request, response) in [
            (&create, create_result),
            (&read, read_result),
            (&apply, apply_result),
        ] {
            assert_eq!(replay_answers_operation(request, &response), id == WALLET);
        }
    }
    let missing_record = result_response(pb::ApplyWalletLifecycleEventResponse::default().into());
    assert!(!replay_answers_operation(&apply, &missing_record));
}

#[test]
fn a_replayed_snapshot_write_must_acknowledge_the_selected_snapshot_and_advance_its_revision() {
    let mut snapshot = pb::FlowSnapshot::default();
    snapshot.id = "flow-1".into();
    for expected_revision in [None, Some(3)] {
        let request = pb::SaveFlowSnapshotRequest {
            snapshot: snapshot.clone().into(),
            expected_revision: expected_revision
                .map(|value| pb::RecordRevision { value })
                .into(),
        }
        .into();
        let advanced = expected_revision.map_or(1, |value| value + 1);
        for (id, revision, accepted) in [
            ("flow-1", Some(advanced), true),
            ("flow-2", Some(advanced), false),
            ("flow-1", expected_revision.or(Some(0)), false),
            ("flow-1", None, false),
        ] {
            let response = result_response(
                pb::SaveFlowSnapshotResponse {
                    snapshot_id: id.into(),
                    revision: revision.map(|value| pb::RecordRevision { value }).into(),
                }
                .into(),
            );
            assert_eq!(replay_answers_operation(&request, &response), accepted);
        }
    }
}
