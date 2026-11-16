// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_wallet_types::{DecisionOutcome, NonEmptyIdentifier, QtspDecisionKind, UnixTimestamp};
use secrecy::SecretBox;

use super::{
    verify_qtsp_decision, QtspDecisionContext, QtspDecisionReceipt, QtspDecisionReceiptClaims,
    QtspDecisionReceiptError, QtspDecisionReceiptErrorReason as Reason, QtspDecisionReceiptResult,
    QtspDecisionReceiptVerifier, QtspDecisionRecord, MAX_QTSP_DECISION_RECEIPT_BYTES,
};

const RECEIPT: &[u8] = b"test verifier envelope";

struct Verifier {
    substitution: Substitution,
}

#[derive(Clone, Copy)]
enum Substitution {
    None,
    Wallet,
    Policy,
    Evidence,
    Artifact,
    Kind,
    Outcome,
    Time,
}

impl QtspDecisionReceiptVerifier for Verifier {
    fn authenticate(
        &self,
        receipt: &QtspDecisionReceipt,
    ) -> QtspDecisionReceiptResult<QtspDecisionReceiptClaims> {
        if receipt.encoded() != RECEIPT {
            return Err(QtspDecisionReceiptError::new(Reason::AuthenticationFailed));
        }
        let mut claims = QtspDecisionReceiptClaims {
            context: context()?,
            kind: QtspDecisionKind::QualifiedElectronicSignature,
            outcome: DecisionOutcome::Accept,
            input_sha256: [4; 32],
            decided_at: at(20)?,
        };
        match self.substitution {
            Substitution::None => {}
            Substitution::Wallet => claims.context.wallet = wallet("other")?,
            Substitution::Policy => claims.context.policy_sha256 = [9; 32],
            Substitution::Evidence => claims.context.evidence_sha256 = [9; 32],
            Substitution::Artifact => claims.input_sha256 = [9; 32],
            Substitution::Kind => claims.kind = QtspDecisionKind::QualifiedElectronicSeal,
            Substitution::Outcome => claims.outcome = DecisionOutcome::Reject,
            Substitution::Time => claims.decided_at = at(21)?,
        }
        Ok(claims)
    }
}

#[test]
fn authenticates_and_retains_the_original_receipt_and_all_audit_fields(
) -> QtspDecisionReceiptResult<()> {
    let expected = context()?;
    let signed = receipt(RECEIPT)?;
    let verified = verify_qtsp_decision(
        record()?,
        &expected,
        signed,
        &Verifier {
            substitution: Substitution::None,
        },
    )?;
    assert_eq!(verified.receipt().encoded(), RECEIPT);
    assert_eq!(verified.record(), &record()?);
    assert_eq!(verified.claims().context.wallet, expected.wallet);
    assert_eq!(
        verified.claims().context.policy_sha256,
        expected.policy_sha256
    );
    assert_eq!(
        verified.claims().context.evidence_sha256,
        expected.evidence_sha256
    );
    Ok(())
}

#[test]
fn rejects_a_signed_but_unrelated_receipt_and_an_unauthenticated_envelope(
) -> QtspDecisionReceiptResult<()> {
    let expected = context()?;
    for substitution in [
        Substitution::Wallet,
        Substitution::Policy,
        Substitution::Evidence,
        Substitution::Artifact,
        Substitution::Kind,
        Substitution::Outcome,
        Substitution::Time,
    ] {
        let result = verify_qtsp_decision(
            record()?,
            &expected,
            receipt(RECEIPT)?,
            &Verifier { substitution },
        );
        assert!(matches!(result, Err(error) if error.reason == Reason::BindingMismatch));
    }
    let result = verify_qtsp_decision(
        record()?,
        &expected,
        receipt(b"unauthenticated")?,
        &Verifier {
            substitution: Substitution::None,
        },
    );
    assert!(matches!(result, Err(error) if error.reason == Reason::AuthenticationFailed));
    Ok(())
}

#[test]
fn rejects_empty_and_oversized_receipts() {
    for length in [0, MAX_QTSP_DECISION_RECEIPT_BYTES + 1] {
        let result = QtspDecisionReceipt::new(SecretBox::new(vec![0; length].into_boxed_slice()));
        assert!(matches!(result, Err(error) if error.reason == Reason::InvalidReceiptSize));
    }
}

fn receipt(bytes: &[u8]) -> QtspDecisionReceiptResult<QtspDecisionReceipt> {
    QtspDecisionReceipt::new(SecretBox::new(bytes.to_vec().into_boxed_slice()))
}

fn record() -> QtspDecisionReceiptResult<QtspDecisionRecord> {
    Ok(QtspDecisionRecord {
        kind: QtspDecisionKind::QualifiedElectronicSignature,
        outcome: DecisionOutcome::Accept,
        input_sha256_b64url: reallyme_codec::base64url::bytes_to_base64url(&[4; 32]),
        decided_at: at(20)?,
    })
}

fn context() -> QtspDecisionReceiptResult<QtspDecisionContext> {
    Ok(QtspDecisionContext {
        wallet: wallet("wallet")?,
        policy_sha256: [2; 32],
        evidence_sha256: [3; 32],
    })
}

fn wallet(value: &str) -> QtspDecisionReceiptResult<NonEmptyIdentifier> {
    NonEmptyIdentifier::try_from(value)
        .map_err(|_| QtspDecisionReceiptError::new(Reason::BindingMismatch))
}

fn at(value: i64) -> QtspDecisionReceiptResult<UnixTimestamp> {
    UnixTimestamp::from_seconds(value)
        .map_err(|_| QtspDecisionReceiptError::new(Reason::BindingMismatch))
}
