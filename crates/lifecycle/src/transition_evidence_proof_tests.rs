// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verify the evidence guard shared by lifecycle application and successor validation.

use reallyme_wallet_types::{UnixTimestamp, MAX_SAFE_UNIX_TIMESTAMP_SECONDS};

use super::{validate_transition_evidence, EvidenceBinding, TransitionBinding};
use crate::{
    LifecycleErrorReason, WalletLifecycleEvent, WalletLifecycleEvidenceKind, WalletLifecycleState,
};

fn timestamp() -> UnixTimestamp {
    let seconds = kani::any_where(|&value| (0..=MAX_SAFE_UNIX_TIMESTAMP_SECONDS).contains(&value));
    UnixTimestamp::from_seconds(seconds).expect("symbolic seconds are in the timestamp domain")
}

#[kani::proof]
fn lifecycle_transition_requires_exact_evidence_binding() {
    let updated_at = timestamp();
    let previous_updated_at = timestamp();
    let occurred_at = timestamp();
    let wallet_id: u8 = kani::any();
    let evidence_wallet_id: u8 = kani::any();
    let evidence_id: u8 = kani::any();
    let previous_evidence_id: Option<u8> = kani::any();
    let event: WalletLifecycleEvent = kani::any();
    // A mismatch must fail on exact event binding even when the evidence
    // is valid for its own event.
    let evidence_event: WalletLifecycleEvent = kani::any();
    let kind: WalletLifecycleEvidenceKind = kani::any();
    let previous_state = kani::any();
    kani::assume(eligible_kind(evidence_event, kind));
    kani::assume(matches_failure_origin(previous_state, evidence_event, kind));
    let present: bool = kani::any();
    let result = validate_transition_evidence(
        TransitionBinding {
            wallet_id: &wallet_id,
            event,
            updated_at,
            previous_updated_at,
            last_evidence_id: previous_evidence_id.as_ref(),
            previous_state,
        },
        present.then_some(EvidenceBinding {
            wallet_id: &evidence_wallet_id,
            id: &evidence_id,
            event: evidence_event,
            occurred_at,
            kind,
            digest_len: 32,
        }),
    );
    let exact_wallet = wallet_id == evidence_wallet_id;
    let exact_event = event == evidence_event;
    let exact_time = occurred_at == updated_at;
    let fresh_id = previous_evidence_id != Some(evidence_id);
    let bound = present && exact_wallet && exact_event && exact_time && fresh_id;
    let expected = if updated_at < previous_updated_at {
        Err(LifecycleErrorReason::ClockRollback)
    } else if bound {
        Ok(())
    } else {
        Err(LifecycleErrorReason::InvalidEvidence)
    };
    assert_eq!(result.map_err(|error| error.reason), expected);
    kani::cover!(bound && updated_at == previous_updated_at && result.is_ok());
    kani::cover!(bound && updated_at < previous_updated_at && result.is_err());
    kani::cover!(
        !present
            && exact_wallet
            && exact_event
            && exact_time
            && fresh_id
            && updated_at >= previous_updated_at
    );
    kani::cover!(
        present
            && !exact_wallet
            && exact_event
            && exact_time
            && fresh_id
            && updated_at >= previous_updated_at
    );
    kani::cover!(
        present
            && exact_wallet
            && !exact_event
            && exact_time
            && fresh_id
            && updated_at >= previous_updated_at
    );
    kani::cover!(
        present
            && exact_wallet
            && exact_event
            && !exact_time
            && fresh_id
            && updated_at >= previous_updated_at
    );
    kani::cover!(
        present
            && exact_wallet
            && exact_event
            && exact_time
            && !fresh_id
            && updated_at >= previous_updated_at
    );
}

#[kani::proof]
fn lifecycle_transition_requires_evidence_for_the_event_and_failure_origin() {
    use WalletLifecycleEvent::MarkFailed;

    let event: WalletLifecycleEvent = kani::any();
    let state: WalletLifecycleState = kani::any();
    let kind: WalletLifecycleEvidenceKind = kani::any();
    let digest_len: usize = kani::any();
    let at = UnixTimestamp::from_seconds(0).expect("epoch is valid");
    let result = validate_transition_evidence(
        TransitionBinding {
            wallet_id: &1_u8,
            event,
            updated_at: at,
            previous_updated_at: at,
            last_evidence_id: None,
            previous_state: state,
        },
        Some(EvidenceBinding {
            wallet_id: &1_u8,
            id: &2_u8,
            event,
            occurred_at: at,
            kind,
            digest_len,
        }),
    );
    let eligible = eligible_kind(event, kind);
    let valid_failure_origin = matches_failure_origin(state, event, kind);
    let expected = if !eligible {
        Err(LifecycleErrorReason::InvalidEvidence)
    } else if digest_len == 0 {
        Err(LifecycleErrorReason::EvidenceDigestRequired)
    } else if digest_len > 128 {
        Err(LifecycleErrorReason::EvidenceDigestTooLarge)
    } else if !valid_failure_origin {
        Err(LifecycleErrorReason::InvalidEvidence)
    } else {
        Ok(())
    };
    assert_eq!(result.map_err(|error| error.reason), expected);
    kani::cover!(
        result.is_ok() && event == MarkFailed && state == WalletLifecycleState::DeletionPending
    );
    kani::cover!(eligible && !valid_failure_origin && digest_len == 128 && result.is_err());
    kani::cover!(result.is_ok() && digest_len == 128);
    kani::cover!(eligible && valid_failure_origin && digest_len == 129 && result.is_err());
}

fn eligible_kind(event: WalletLifecycleEvent, kind: WalletLifecycleEvidenceKind) -> bool {
    use WalletLifecycleEvent::{
        BeginDeletion, BeginMigration, BeginProvisioning, BeginRecovery, BeginWithdrawal,
        CompleteDeletion, CompleteMigration, CompleteProvisioning, CompleteRecovery,
        CompleteWithdrawal, MarkFailed, Reactivate, RetryProvisioning, Suspend,
    };
    use WalletLifecycleEvidenceKind as Kind;

    match event {
        BeginProvisioning | RetryProvisioning => kind == Kind::Provisioning,
        CompleteProvisioning => matches!(kind, Kind::Provisioning | Kind::Backup),
        BeginRecovery | CompleteRecovery => matches!(kind, Kind::Recovery | Kind::Restore),
        BeginMigration | CompleteMigration => {
            matches!(
                kind,
                Kind::Migration | Kind::PortabilityExport | Kind::PortabilityImport
            ) || (event == CompleteMigration && kind == Kind::Backup)
        }
        BeginWithdrawal | CompleteWithdrawal => kind == Kind::Withdrawal,
        BeginDeletion | CompleteDeletion => kind == Kind::Deletion,
        Suspend => kind == Kind::Suspension,
        Reactivate => kind == Kind::Reactivation,
        MarkFailed => {
            matches!(
                kind,
                Kind::Provisioning
                    | Kind::Recovery
                    | Kind::Migration
                    | Kind::Withdrawal
                    | Kind::Deletion
            )
        }
    }
}

fn matches_failure_origin(
    state: WalletLifecycleState,
    event: WalletLifecycleEvent,
    kind: WalletLifecycleEvidenceKind,
) -> bool {
    use WalletLifecycleEvidenceKind as Kind;
    use WalletLifecycleState as State;

    event != WalletLifecycleEvent::MarkFailed
        || match state {
            State::Provisioning => kind == Kind::Provisioning,
            State::RecoveryPending => kind == Kind::Recovery,
            State::MigrationPending => kind == Kind::Migration,
            State::WithdrawalPending => kind == Kind::Withdrawal,
            State::DeletionPending => kind == Kind::Deletion,
            // The state graph separately rejects MarkFailed from these states.
            _ => true,
        }
}
