// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Preserve the legacy wallet wire reasons at the optional ZK adapter boundary.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;

use crate::ErrorReason;

/// Map an optional ZK integration failure into the stable wallet reason.
#[must_use]
pub const fn map_zk_wallet_error_reason(reason: ErrorReason) -> pb::WalletErrorReason {
    match reason {
        ErrorReason::ProverUnavailable => {
            pb::WalletErrorReason::WALLET_ERROR_REASON_ZK_PROVER_UNAVAILABLE
        }
        // A suite Wallet refuses to use is unsupported, not a failed proof.
        ErrorReason::UnsupportedProofSuite => {
            pb::WalletErrorReason::WALLET_ERROR_REASON_UNSUPPORTED_ALGORITHM
        }
        ErrorReason::SessionBindingInvalid
        | ErrorReason::ProofMetadataMismatch
        | ErrorReason::ProofFailed
        | ErrorReason::UnsupportedCircuit
        | ErrorReason::InvalidArtifactIdentity
        | ErrorReason::InvalidArtifactScope
        | ErrorReason::ArtifactBindingMismatch
        | ErrorReason::ArtifactExpired
        | ErrorReason::InvalidArtifactEncoding => {
            pb::WalletErrorReason::WALLET_ERROR_REASON_ZK_PROOF_FAILED
        }
    }
}

/// Map an optional ZK integration failure into the historical flow detail.
#[must_use]
pub const fn map_zk_flow_error_reason(reason: ErrorReason) -> pb::FlowErrorReason {
    match reason {
        ErrorReason::ProverUnavailable => {
            pb::FlowErrorReason::FLOW_ERROR_REASON_ZK_PROVER_UNAVAILABLE
        }
        ErrorReason::SessionBindingInvalid
        | ErrorReason::ProofMetadataMismatch
        | ErrorReason::ProofFailed
        | ErrorReason::UnsupportedCircuit
        | ErrorReason::UnsupportedProofSuite
        | ErrorReason::InvalidArtifactIdentity
        | ErrorReason::InvalidArtifactScope
        | ErrorReason::ArtifactBindingMismatch
        | ErrorReason::ArtifactExpired
        | ErrorReason::InvalidArtifactEncoding => {
            pb::FlowErrorReason::FLOW_ERROR_REASON_ZK_PROOF_FAILED
        }
    }
}

#[cfg(test)]
#[path = "map_error_reason_tests.rs"]
mod tests;

/// Preserve every Wallet-to-ZK reason in the shared contract.
#[must_use]
pub const fn map_zk_detail_reason(
    reason: crate::ErrorReason,
) -> reallyme_wallet_proto::generated::proto::reallyme::wallet::v1::WalletZkErrorReason {
    use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1::WalletZkErrorReason as Wire;
    match reason {
        crate::ErrorReason::ProverUnavailable => Wire::WALLET_ZK_ERROR_REASON_PROVER_UNAVAILABLE,
        crate::ErrorReason::SessionBindingInvalid => {
            Wire::WALLET_ZK_ERROR_REASON_SESSION_BINDING_INVALID
        }
        crate::ErrorReason::ProofMetadataMismatch => {
            Wire::WALLET_ZK_ERROR_REASON_PROOF_METADATA_MISMATCH
        }
        crate::ErrorReason::ProofFailed => Wire::WALLET_ZK_ERROR_REASON_PROOF_FAILED,
        crate::ErrorReason::UnsupportedCircuit => Wire::WALLET_ZK_ERROR_REASON_UNSUPPORTED_CIRCUIT,
        crate::ErrorReason::UnsupportedProofSuite => {
            Wire::WALLET_ZK_ERROR_REASON_UNSUPPORTED_PROOF_SUITE
        }
        crate::ErrorReason::InvalidArtifactIdentity => {
            Wire::WALLET_ZK_ERROR_REASON_INVALID_ARTIFACT_IDENTITY
        }
        crate::ErrorReason::InvalidArtifactScope => {
            Wire::WALLET_ZK_ERROR_REASON_INVALID_ARTIFACT_SCOPE
        }
        crate::ErrorReason::ArtifactBindingMismatch => {
            Wire::WALLET_ZK_ERROR_REASON_ARTIFACT_BINDING_MISMATCH
        }
        crate::ErrorReason::ArtifactExpired => Wire::WALLET_ZK_ERROR_REASON_ARTIFACT_EXPIRED,
        crate::ErrorReason::InvalidArtifactEncoding => {
            Wire::WALLET_ZK_ERROR_REASON_INVALID_ARTIFACT_ENCODING
        }
    }
}

/// Build the canonical Wallet error for the optional ZK integration.
#[must_use]
pub fn zk_error_to_proto(
    reason: crate::ErrorReason,
) -> reallyme_wallet_proto::generated::proto::reallyme::wallet::v1::WalletError {
    use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
    pb::WalletError {
        reason: map_zk_wallet_error_reason(reason).into(),
        detail: Some(pb::wallet_error::Detail::WalletZk(
            map_zk_detail_reason(reason).into(),
        )),
    }
}
