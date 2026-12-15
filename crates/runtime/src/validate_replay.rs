// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Check that a journaled response answers the operation being retried.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;

/// Return whether a replayed response may be released for `operation`.
///
/// A replay record is matched to its request only by digest, and the journal
/// lives in provider storage. Before releasing stored bytes, the runtime also
/// requires the stored outcome to be an error or the result variant for this
/// exact operation. Lifecycle results must also identify the same Wallet Unit.
/// A successful once-only presentation-copy claim uses a terminal claim marker
/// instead of replaying the copy.
pub(crate) fn replay_answers_operation(
    operation: &pb::wallet_operation_request::Operation,
    response: &pb::WalletOperationResponse,
) -> bool {
    use pb::wallet_operation_request::Operation as Request;
    use pb::wallet_operation_result::Result as Result_;

    let result = match response.outcome.as_ref() {
        Some(pb::wallet_operation_response::Outcome::Error(_)) => return true,
        Some(pb::wallet_operation_response::Outcome::Result(result)) => result.result.as_ref(),
        None => return false,
    };
    match (operation, result) {
        (Request::ImportCredential(request), Some(Result_::ImportCredential(response))) => {
            request.credential_id == response.credential_id
        }
        (
            Request::PutWalletLifecycleRecord(request),
            Some(Result_::PutWalletLifecycleRecord(response)),
        ) => same_wallet(
            request.record.as_option(),
            response.wallet_instance_id.as_str(),
        ),
        (
            Request::GetWalletLifecycleRecord(request),
            Some(Result_::GetWalletLifecycleRecord(response)),
        ) => same_wallet(
            response.record.as_option(),
            request.wallet_instance_id.as_str(),
        ),
        (
            Request::ApplyWalletLifecycleEvent(request),
            Some(Result_::ApplyWalletLifecycleEvent(response)),
        ) => same_wallet(
            response.record.as_option(),
            request.wallet_instance_id.as_str(),
        ),
        (Request::SaveFlowSnapshot(request), Some(Result_::SaveFlowSnapshot(response))) => {
            request.snapshot.as_option().is_some_and(|snapshot| {
                !snapshot.id.is_empty() && snapshot.id == response.snapshot_id
            }) && response.revision.as_option().is_some_and(|revision| {
                revision.value
                    > request
                        .expected_revision
                        .as_option()
                        .map_or(0, |expected| expected.value)
            })
        }
        (
            Request::AppendWalletLifecycleEvidence(_),
            Some(Result_::AppendWalletLifecycleEvidence(_)),
        )
        | (Request::PutCredentialRecord(_), Some(Result_::PutCredentialRecord(_)))
        | (Request::GetCredentialRecord(_), Some(Result_::GetCredentialRecord(_)))
        | (
            Request::ApplyCredentialStatusEvidence(_),
            Some(Result_::ApplyCredentialStatusEvidence(_)),
        )
        | (Request::DeleteCredentialRecord(_), Some(Result_::DeleteCredentialRecord(_)))
        | (
            Request::EvaluateVerifierEntitlement(_),
            Some(Result_::EvaluateVerifierEntitlement(_)),
        )
        | (Request::GetFlowSnapshot(_), Some(Result_::GetFlowSnapshot(_)))
        | (Request::AppendTransactionLog(_), Some(Result_::AppendTransactionLog(_)))
        | (Request::AppendQtspDecision(_), Some(Result_::AppendQtspDecision(_))) => true,
        _ => false,
    }
}

fn same_wallet(record: Option<&pb::WalletLifecycleRecord>, wallet_instance_id: &str) -> bool {
    !wallet_instance_id.is_empty()
        && record.is_some_and(|record| record.wallet_instance_id == wallet_instance_id)
}

#[cfg(test)]
#[path = "validate_replay_tests.rs"]
mod tests;
