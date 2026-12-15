// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_wallet_types::MAX_SAFE_UNIX_TIMESTAMP_SECONDS;

use super::{DecisionBinding, DecisionOutcome, QtspDecisionKind, UnixTimestamp};

#[kani::proof]
#[kani::unwind(34)]
fn qtsp_receipt_requires_exact_decision_and_evidence_context() {
    let (wallet, signed_wallet): (u8, u8) = kani::any();
    let (policy, signed_policy): ([u8; 32], [u8; 32]) = kani::any();
    let (evidence, signed_evidence): ([u8; 32], [u8; 32]) = kani::any();
    let (artifact, signed_artifact): ([u8; 32], [u8; 32]) = kani::any();
    let (kind, signed_kind) = (decision_kind(), decision_kind());
    let (outcome, signed_outcome) = (decision_outcome(), decision_outcome());
    let (decided_at, signed_time) = (time(), time());

    let request = DecisionBinding {
        wallet: &wallet,
        policy: &policy,
        evidence: &evidence,
        artifact: &artifact,
        kind,
        outcome,
        decided_at,
    };
    let signed = DecisionBinding {
        wallet: &signed_wallet,
        policy: &signed_policy,
        evidence: &signed_evidence,
        artifact: &signed_artifact,
        kind: signed_kind,
        outcome: signed_outcome,
        decided_at: signed_time,
    };
    let matched = request.matches(signed);
    assert_eq!(
        matched,
        wallet == signed_wallet
            && policy == signed_policy
            && policy != [0; 32]
            && evidence == signed_evidence
            && evidence != [0; 32]
            && artifact == signed_artifact
            && kind == signed_kind
            && outcome == signed_outcome
            && decided_at == signed_time
    );
    kani::cover!(matched);
}

fn decision_kind() -> QtspDecisionKind {
    match kani::any_where(|&value: &u8| value < 5) {
        0 => QtspDecisionKind::RelyingPartyRegistrationCertificate,
        1 => QtspDecisionKind::IssuerTrustChain,
        2 => QtspDecisionKind::CredentialStatus,
        3 => QtspDecisionKind::QualifiedElectronicSignature,
        _ => QtspDecisionKind::QualifiedElectronicSeal,
    }
}

fn decision_outcome() -> DecisionOutcome {
    if kani::any() {
        DecisionOutcome::Accept
    } else {
        DecisionOutcome::Reject
    }
}

fn time() -> UnixTimestamp {
    let seconds =
        kani::any_where(|&seconds| (0..=MAX_SAFE_UNIX_TIMESTAMP_SECONDS).contains(&seconds));
    UnixTimestamp::from_seconds(seconds).expect("symbolic value is a valid timestamp")
}
