// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded proofs against the Wallet Unit lifecycle implementation.

use crate::{
    authorize_operation::ensure_state_operation_allowed, transition::next_state,
    LifecycleErrorReason, WalletLifecycleEvent as Event, WalletLifecycleState as State,
    WalletOperation as Operation,
};

#[kani::proof]
#[kani::unwind(4)]
fn lifecycle_operation_permissions() {
    let state = kani::any::<State>();
    let failed_from = kani::any::<Option<State>>();
    let operation = kani::any::<Operation>();

    let terminal = matches!(state, State::Withdrawn | State::Deleted);
    let retiring = matches!(state, State::WithdrawalPending | State::DeletionPending)
        || (state == State::Failed
            && matches!(
                failed_from,
                Some(State::WithdrawalPending | State::DeletionPending)
            ));
    let allowed = match operation {
        Operation::DeleteWallet | Operation::ReadTransactionHistory => true,
        Operation::RecordTransactionHistory => !terminal,
        Operation::ReadWalletRecords => !terminal && !retiring,
        Operation::RefreshCredentialStatus => matches!(state, State::Active | State::Suspended),
        Operation::BeginIssuance
        | Operation::PresentCredential
        | Operation::SignWithWalletKey
        | Operation::RefreshCredential
        | Operation::RenewCredential
        | Operation::ArchiveCredential
        | Operation::ExportCredential
        | Operation::RenewAttestation => state == State::Active,
    };
    let result = ensure_state_operation_allowed(state, failed_from, operation);
    assert_eq!(result.is_ok(), allowed);
    if !allowed {
        let reason = match state {
            State::Deleted => LifecycleErrorReason::WalletDeleted,
            State::Withdrawn => LifecycleErrorReason::WalletWithdrawn,
            _ => LifecycleErrorReason::WalletNotActive,
        };
        assert!(result.is_err_and(|error| error.reason == reason));
    }
    kani::cover!(result.is_ok() && operation == Operation::SignWithWalletKey);
    kani::cover!(result.is_err() && operation == Operation::SignWithWalletKey);
}

#[kani::proof]
#[kani::unwind(4)]
fn lifecycle_transition_preserves_authority() {
    let prior = kani::any::<State>();
    let resume = kani::any::<Option<State>>();
    let failed_from = kani::any::<Option<State>>();
    let event = kani::any::<Event>();
    let retry_authorized: bool = kani::any();
    let result = next_state(prior, resume, failed_from, event, retry_authorized);

    // Express privileged destinations in terms of their necessary predecessor
    // and event. Include invalid provenance combinations in the proof.
    if let Ok(next) = result {
        assert!(prior != State::Deleted);
        assert!(prior != State::Withdrawn || next == State::DeletionPending);
        if next == State::Active {
            assert!(matches!(
                (prior, event),
                (State::Provisioning, Event::CompleteProvisioning)
                    | (State::Suspended, Event::Reactivate)
                    | (State::RecoveryPending, Event::CompleteRecovery)
                    | (State::MigrationPending, Event::CompleteMigration)
            ));
        }
        if matches!(event, Event::CompleteRecovery | Event::CompleteMigration) {
            assert!(matches!(next, State::Active | State::Suspended));
            assert!(resume == Some(next));
        }
        if prior == State::Failed {
            if event == Event::BeginRecovery {
                assert!(retry_authorized && failed_from == Some(State::RecoveryPending));
            }
            if event == Event::BeginMigration {
                assert!(retry_authorized && failed_from == Some(State::MigrationPending));
            }
        }
        kani::cover!(event == Event::CompleteProvisioning && next == State::Active);
        kani::cover!(event == Event::CompleteRecovery && next == State::Suspended);
        kani::cover!(prior == State::Withdrawn && next == State::DeletionPending);
        kani::cover!(prior == State::Failed && next == State::MigrationPending);
    }
    kani::cover!(prior == State::Deleted && result.is_err());
    kani::cover!(
        prior == State::Failed
            && event == Event::BeginRecovery
            && failed_from == Some(State::RecoveryPending)
            && !retry_authorized
            && result.is_err()
    );
}
