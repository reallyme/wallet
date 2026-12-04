// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::encode::encode_wallet_operation_response;

use super::{
    UnixTimestamp, WalletImportCommitDecision, WalletImportCommitWindow,
    WalletImportStorageErrorReason, Zeroizing, MAX_WALLET_PROVIDER_PROTO_MESSAGE_BYTES,
};

fn timestamp(seconds: i64) -> Result<UnixTimestamp, WalletImportStorageErrorReason> {
    UnixTimestamp::from_seconds(seconds).map_err(|_| WalletImportStorageErrorReason::InvalidRequest)
}

#[test]
fn storage_errors_use_canonical_generated_reason_codes_and_reject_unspecified() {
    for reason in [
        WalletImportStorageErrorReason::InvalidRequest,
        WalletImportStorageErrorReason::Denied,
        WalletImportStorageErrorReason::AuthorizationExpired,
        WalletImportStorageErrorReason::Conflict,
        WalletImportStorageErrorReason::Unavailable,
    ] {
        let canonical = pb::WalletImportStorageErrorReason::from(reason);
        assert_eq!(
            WalletImportStorageErrorReason::try_from(canonical),
            Ok(reason)
        );
    }
    assert_eq!(
        WalletImportStorageErrorReason::try_from(pb::WalletImportStorageErrorReason::Unspecified),
        Err(WalletImportStorageErrorReason::InvalidRequest)
    );
}

#[test]
fn commit_window_rejects_rollback_and_the_exclusive_deadline(
) -> Result<(), WalletImportStorageErrorReason> {
    let window = WalletImportCommitWindow::new(timestamp(100)?, timestamp(110)?)?;
    for seconds in [100, 101, 109] {
        assert_eq!(window.validate_at(timestamp(seconds)?), Ok(()));
    }
    for seconds in [0, 99, 110, 111] {
        assert_eq!(
            window.validate_at(timestamp(seconds)?),
            Err(WalletImportStorageErrorReason::AuthorizationExpired)
        );
    }
    Ok(())
}

#[test]
fn commit_window_rejects_empty_and_reversed_bounds() -> Result<(), WalletImportStorageErrorReason> {
    for expires in [99, 100] {
        assert!(matches!(
            WalletImportCommitWindow::new(timestamp(100)?, timestamp(expires)?),
            Err(WalletImportStorageErrorReason::InvalidRequest)
        ));
    }
    Ok(())
}

#[test]
fn commit_decision_retains_exact_generated_acknowledgment_and_time_guard(
) -> Result<(), WalletImportStorageErrorReason> {
    let response = pb::WalletOperationResponse {
        outcome: Some(
            pb::WalletOperationResult {
                result: Some(
                    pb::ImportCredentialResponse {
                        credential_id: "credential-fixture".into(),
                    }
                    .into(),
                ),
            }
            .into(),
        ),
    };
    let canonical = encode_wallet_operation_response(&response)
        .map_err(|_| WalletImportStorageErrorReason::InvalidRequest)?;
    let window = WalletImportCommitWindow::new(timestamp(100)?, timestamp(110)?)?;
    let decision =
        WalletImportCommitDecision::new(window, Zeroizing::new(canonical.as_slice().to_vec()))?;
    assert_eq!(decision.window().validate_at(timestamp(109)?), Ok(()));
    assert_eq!(
        decision.window().validate_at(timestamp(110)?),
        Err(WalletImportStorageErrorReason::AuthorizationExpired)
    );
    assert_eq!(decision.into_response().as_slice(), canonical.as_slice());
    Ok(())
}

#[test]
fn commit_decision_rejects_empty_and_oversized_acknowledgments(
) -> Result<(), WalletImportStorageErrorReason> {
    let window = WalletImportCommitWindow::new(timestamp(100)?, timestamp(110)?)?;
    let oversized_length = MAX_WALLET_PROVIDER_PROTO_MESSAGE_BYTES
        .checked_add(1)
        .ok_or(WalletImportStorageErrorReason::InvalidRequest)?;
    for bytes in [Vec::new(), vec![0; oversized_length]] {
        assert!(matches!(
            WalletImportCommitDecision::new(window, Zeroizing::new(bytes)),
            Err(WalletImportStorageErrorReason::InvalidRequest)
        ));
    }
    Ok(())
}
