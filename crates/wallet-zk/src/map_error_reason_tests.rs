// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{map_zk_flow_error_reason, map_zk_wallet_error_reason, pb};
use crate::ErrorReason;

#[test]
fn exact_zk_details_remain_distinct_from_the_legacy_category() {
    let reasons = [
        ErrorReason::ProverUnavailable,
        ErrorReason::SessionBindingInvalid,
        ErrorReason::ProofMetadataMismatch,
        ErrorReason::ProofFailed,
        ErrorReason::UnsupportedCircuit,
        ErrorReason::UnsupportedProofSuite,
        ErrorReason::InvalidArtifactIdentity,
        ErrorReason::InvalidArtifactScope,
        ErrorReason::ArtifactBindingMismatch,
        ErrorReason::ArtifactExpired,
        ErrorReason::InvalidArtifactEncoding,
    ];
    let mut details = std::collections::HashSet::new();
    for reason in reasons {
        let error = super::zk_error_to_proto(reason);
        assert_eq!(
            error.reason.as_known(),
            Some(map_zk_wallet_error_reason(reason))
        );
        assert!(
            matches!(error.detail.as_ref(), Some(pb::wallet_error::Detail::WalletZk(detail)) if detail.as_known() == Some(super::map_zk_detail_reason(reason)))
        );
        assert!(details.insert(super::map_zk_detail_reason(reason)));
    }
}

#[test]
fn every_zk_failure_has_a_stable_wire_reason() {
    assert_eq!(
        map_zk_wallet_error_reason(ErrorReason::ProverUnavailable),
        pb::WalletErrorReason::WALLET_ERROR_REASON_ZK_PROVER_UNAVAILABLE
    );
    assert_eq!(
        map_zk_flow_error_reason(ErrorReason::ProverUnavailable),
        pb::FlowErrorReason::FLOW_ERROR_REASON_ZK_PROVER_UNAVAILABLE
    );
    assert_eq!(
        map_zk_wallet_error_reason(ErrorReason::UnsupportedProofSuite),
        pb::WalletErrorReason::WALLET_ERROR_REASON_UNSUPPORTED_ALGORITHM
    );
    for reason in [
        ErrorReason::SessionBindingInvalid,
        ErrorReason::ProofMetadataMismatch,
        ErrorReason::ProofFailed,
        ErrorReason::UnsupportedCircuit,
        ErrorReason::InvalidArtifactIdentity,
        ErrorReason::InvalidArtifactScope,
        ErrorReason::ArtifactBindingMismatch,
        ErrorReason::ArtifactExpired,
        ErrorReason::InvalidArtifactEncoding,
    ] {
        assert_eq!(
            map_zk_wallet_error_reason(reason),
            pb::WalletErrorReason::WALLET_ERROR_REASON_ZK_PROOF_FAILED
        );
        assert_eq!(
            map_zk_flow_error_reason(reason),
            pb::FlowErrorReason::FLOW_ERROR_REASON_ZK_PROOF_FAILED
        );
    }
}
