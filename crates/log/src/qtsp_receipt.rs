// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bind an authenticated QTSP receipt to the exact decision that enters the audit log.

use reallyme_wallet_types::{
    DecisionOutcome, NonEmptyIdentifier, QtspDecisionKind, QtspDecisionRecord, UnixTimestamp,
    TRANSACTION_LOG_HASH_BYTES,
};
use secrecy::{ExposeSecret, SecretBox};
use thiserror::Error;
use zeroize::ZeroizeOnDrop;

use crate::{validate::qtsp_artifact_digest, WalletLogErrorReason, WalletLogResult};

const MAX_DECISION_RECEIPT_BYTES: usize = 16 * 1024;

/// Result of binding a verifier-issued receipt to a Wallet audit decision.
pub type QtspDecisionReceiptResult<T> = Result<T, QtspDecisionReceiptError>;

/// Typed receipt validation failure.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("QTSP decision receipt rejected: {reason}")]
pub struct QtspDecisionReceiptError {
    /// Stable reason without decision or evidence contents.
    pub reason: QtspDecisionReceiptErrorReason,
}

impl QtspDecisionReceiptError {
    /// Construct an audit-safe receipt error.
    #[must_use]
    pub const fn new(reason: QtspDecisionReceiptErrorReason) -> Self {
        Self { reason }
    }
}

/// Reasons the receipt-backed path cannot accept an audit decision.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum QtspDecisionReceiptErrorReason {
    /// The decision record failed structural validation.
    #[error("{0}")]
    InvalidDecision(WalletLogErrorReason),
    /// A signed receipt was missing or exceeded the protected input limit.
    #[error("invalid_decision_receipt_size")]
    InvalidReceiptSize,
    /// The configured verifier could not authenticate the signed decision.
    #[error("decision_receipt_authentication_failed")]
    AuthenticationFailed,
    /// The authenticated receipt describes a different decision or trust context.
    #[error("decision_receipt_binding_mismatch")]
    BindingMismatch,
}

/// The independently configured context for a qualified trust decision.
#[derive(ZeroizeOnDrop)]
pub struct QtspDecisionContext {
    /// Wallet Unit that requested the evaluation.
    pub wallet: NonEmptyIdentifier,
    /// SHA-256 of the canonical policy and version the host selected.
    pub policy_sha256: [u8; TRANSACTION_LOG_HASH_BYTES],
    /// SHA-256 of the canonical evidence set the host supplied to evaluate.
    pub evidence_sha256: [u8; TRANSACTION_LOG_HASH_BYTES],
}

/// Signed payload as decoded by the configured QTSP receipt verifier.
#[derive(ZeroizeOnDrop)]
pub struct QtspDecisionReceiptClaims {
    /// Wallet identity, policy and evidence identities covered by the signature.
    pub context: QtspDecisionContext,
    /// Exact operation evaluated.
    pub kind: QtspDecisionKind,
    /// Outcome authenticated by the receipt issuer.
    pub outcome: DecisionOutcome,
    /// SHA-256 of the exact evaluated artifact.
    pub input_sha256: [u8; TRANSACTION_LOG_HASH_BYTES],
    /// Decision time authenticated by the receipt issuer.
    pub decided_at: UnixTimestamp,
}

/// Bounded original signed receipt retained for independent audit.
#[derive(ZeroizeOnDrop)]
pub struct QtspDecisionReceipt(SecretBox<[u8]>);

impl QtspDecisionReceipt {
    /// Accept an owned encoded receipt. Trust is established by the verifier at use.
    pub fn new(encoded: SecretBox<[u8]>) -> QtspDecisionReceiptResult<Self> {
        let bytes = encoded.expose_secret();
        if bytes.is_empty() || bytes.len() > MAX_DECISION_RECEIPT_BYTES {
            return Err(QtspDecisionReceiptError::new(
                QtspDecisionReceiptErrorReason::InvalidReceiptSize,
            ));
        }
        Ok(Self(encoded))
    }

    /// Borrow the original evidence for a trusted verifier or protected audit store.
    #[must_use]
    pub fn encoded(&self) -> &[u8] {
        self.0.expose_secret()
    }
}

/// Trust boundary for an independently configured decision receipt issuer.
pub trait QtspDecisionReceiptVerifier {
    /// Verify signature, issuer authority, receipt type, and canonical encoding.
    ///
    /// Return claims authenticated by the envelope itself. Implementations must use their
    /// configured trust roots and must never fill missing claims from the wallet's request.
    fn authenticate(
        &self,
        receipt: &QtspDecisionReceipt,
    ) -> QtspDecisionReceiptResult<QtspDecisionReceiptClaims>;
}

/// Audit capability issued after a receipt authenticates the exact Wallet decision.
#[derive(ZeroizeOnDrop)]
pub struct VerifiedQtspDecision {
    record: QtspDecisionRecord,
    claims: QtspDecisionReceiptClaims,
    receipt: QtspDecisionReceipt,
}

impl VerifiedQtspDecision {
    /// Borrow the decision and the receipt as one audit unit.
    #[must_use]
    pub const fn record(&self) -> &QtspDecisionRecord {
        &self.record
    }

    /// Borrow the authenticated Wallet, policy and evidence binding.
    #[must_use]
    pub const fn claims(&self) -> &QtspDecisionReceiptClaims {
        &self.claims
    }

    /// Borrow the signed receipt for protected storage and audit re-verification.
    #[must_use]
    pub const fn receipt(&self) -> &QtspDecisionReceipt {
        &self.receipt
    }
}

/// Append-only storage for decisions backed by a verifier-issued receipt.
pub trait VerifiedQtspDecisionLog {
    /// Atomically persist the decision and original receipt as one protected record.
    ///
    /// An exact retry may acknowledge the existing record. A different entry for the same
    /// Wallet, kind, artifact and decision time must fail without replacing either value.
    fn append_verified_qtsp_decision(
        &mut self,
        decision: VerifiedQtspDecision,
    ) -> WalletLogResult<()>;
}

/// Authenticate the receipt and require exact evidence, policy and decision binding.
pub fn verify_qtsp_decision(
    record: QtspDecisionRecord,
    expected: &QtspDecisionContext,
    receipt: QtspDecisionReceipt,
    verifier: &dyn QtspDecisionReceiptVerifier,
) -> QtspDecisionReceiptResult<VerifiedQtspDecision> {
    let artifact = qtsp_artifact_digest(&record).map_err(|error| {
        QtspDecisionReceiptError::new(QtspDecisionReceiptErrorReason::InvalidDecision(
            error.reason,
        ))
    })?;
    let claims = verifier.authenticate(&receipt).map_err(|_| {
        QtspDecisionReceiptError::new(QtspDecisionReceiptErrorReason::AuthenticationFailed)
    })?;
    let requested = DecisionBinding {
        wallet: &expected.wallet,
        policy: &expected.policy_sha256,
        evidence: &expected.evidence_sha256,
        artifact: &artifact,
        kind: record.kind,
        outcome: record.outcome,
        decided_at: record.decided_at,
    };
    let authenticated = DecisionBinding {
        wallet: &claims.context.wallet,
        policy: &claims.context.policy_sha256,
        evidence: &claims.context.evidence_sha256,
        artifact: &claims.input_sha256,
        kind: claims.kind,
        outcome: claims.outcome,
        decided_at: claims.decided_at,
    };
    if !requested.matches(authenticated) {
        return Err(QtspDecisionReceiptError::new(
            QtspDecisionReceiptErrorReason::BindingMismatch,
        ));
    }
    Ok(VerifiedQtspDecision {
        record,
        claims,
        receipt,
    })
}

#[derive(PartialEq, Eq)]
struct DecisionBinding<'a, Wallet> {
    wallet: &'a Wallet,
    policy: &'a [u8; TRANSACTION_LOG_HASH_BYTES],
    evidence: &'a [u8; TRANSACTION_LOG_HASH_BYTES],
    artifact: &'a [u8; TRANSACTION_LOG_HASH_BYTES],
    kind: QtspDecisionKind,
    outcome: DecisionOutcome,
    decided_at: UnixTimestamp,
}

impl<Wallet: Eq> DecisionBinding<'_, Wallet> {
    fn matches(&self, other: Self) -> bool {
        self == &other
            && *self.policy != [0; TRANSACTION_LOG_HASH_BYTES]
            && *self.evidence != [0; TRANSACTION_LOG_HASH_BYTES]
    }
}

#[cfg(test)]
#[path = "qtsp_receipt_tests.rs"]
mod tests;

#[cfg(kani)]
#[path = "qtsp_receipt_proof_tests.rs"]
mod proofs;
