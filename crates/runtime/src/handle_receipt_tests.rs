// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_wallet_log::{
    verify_qtsp_decision, QtspDecisionContext, QtspDecisionReceipt, QtspDecisionReceiptClaims,
    QtspDecisionReceiptError, QtspDecisionReceiptErrorReason, QtspDecisionReceiptResult,
    QtspDecisionReceiptVerifier, VerifiedQtspDecision, VerifiedQtspDecisionLog, WalletLogResult,
};
use secrecy::SecretBox;

use super::{
    active_backend, id, timestamp_at, wallet, MemoryBackend, RuntimeErrorReason, TestError,
    WalletCoreRuntime,
};

#[test]
fn receipt_backed_qtsp_append_requires_the_bound_wallet_active_lifecycle_and_trusted_time(
) -> Result<(), TestError> {
    struct Verifier(std::cell::RefCell<Option<QtspDecisionReceiptClaims>>);

    impl QtspDecisionReceiptVerifier for Verifier {
        fn authenticate(
            &self,
            receipt: &QtspDecisionReceipt,
        ) -> QtspDecisionReceiptResult<QtspDecisionReceiptClaims> {
            if receipt.encoded() != b"qtsp fixture" {
                return Err(QtspDecisionReceiptError::new(
                    QtspDecisionReceiptErrorReason::AuthenticationFailed,
                ));
            }
            self.0
                .borrow_mut()
                .take()
                .ok_or(QtspDecisionReceiptError::new(
                    QtspDecisionReceiptErrorReason::AuthenticationFailed,
                ))
        }
    }

    #[derive(Default)]
    struct Audit(Option<VerifiedQtspDecision>);

    impl VerifiedQtspDecisionLog for Audit {
        fn append_verified_qtsp_decision(
            &mut self,
            decision: VerifiedQtspDecision,
        ) -> WalletLogResult<()> {
            self.0 = Some(decision);
            Ok(())
        }
    }

    let verify = |wallet: &str, seconds: i64| -> Result<VerifiedQtspDecision, TestError> {
        let context = || -> Result<QtspDecisionContext, TestError> {
            Ok(QtspDecisionContext {
                wallet: id(wallet)?,
                policy_sha256: [1; 32],
                evidence_sha256: [2; 32],
            })
        };
        let record = wallet::QtspDecisionRecord {
            kind: wallet::QtspDecisionKind::QualifiedElectronicSignature,
            outcome: wallet::DecisionOutcome::Accept,
            input_sha256_b64url: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            decided_at: timestamp_at(seconds)?,
        };
        let signed = QtspDecisionReceiptClaims {
            context: context()?,
            kind: record.kind,
            outcome: record.outcome,
            input_sha256: [0; 32],
            decided_at: record.decided_at,
        };
        let receipt =
            QtspDecisionReceipt::new(SecretBox::new(b"qtsp fixture".to_vec().into_boxed_slice()))?;
        Ok(verify_qtsp_decision(
            record,
            &context()?,
            receipt,
            &Verifier(std::cell::RefCell::new(Some(signed))),
        )?)
    };

    let mut backend = active_backend()?;
    backend.trusted_now_seconds = Some(20);
    let mut runtime = WalletCoreRuntime::new(backend);
    let mut audit = Audit::default();
    assert!(matches!(
        runtime.append_verified_qtsp_decision(verify("another-unit", 12)?, &mut audit),
        Err(error) if error.reason == RuntimeErrorReason::LifecyclePolicyDenied
    ));
    assert!(matches!(
        runtime.append_verified_qtsp_decision(verify("wallet-unit-1", 81)?, &mut audit),
        Err(error) if error.reason == RuntimeErrorReason::RecordClockSkew
    ));
    let mut inactive = WalletCoreRuntime::new(MemoryBackend::default());
    inactive.backend_mut().trusted_now_seconds = Some(20);
    assert!(matches!(
        inactive.append_verified_qtsp_decision(verify("wallet-unit-1", 12)?, &mut audit),
        Err(error) if error.reason == RuntimeErrorReason::LifecycleStoreRejected
    ));
    assert!(audit.0.is_none());
    runtime.append_verified_qtsp_decision(verify("wallet-unit-1", 12)?, &mut audit)?;
    let record = audit.0.as_ref().ok_or(TestError::MissingResponseField)?;
    assert_eq!(record.receipt().encoded(), b"qtsp fixture");
    assert_eq!(record.record().outcome, wallet::DecisionOutcome::Accept);
    assert_eq!(runtime.backend().qtsp_decision_count, 0);
    Ok(())
}
