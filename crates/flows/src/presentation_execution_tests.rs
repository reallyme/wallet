// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::cell::Cell;

use reallyme_wallet_lifecycle::{WalletExecutionError, WalletExecutionErrorReason as Reason};
use reallyme_wallet_storage::{StorageError, StorageErrorReason, StorageResult};

use super::{
    audit_rejected, dispatch_at_generation, refused, DispatchedPresentation, NonEmptyIdentifier,
    PresentationExecutionError, PresentationExecutionErrorReason, PresentationExecutionResult,
    TransactionLogEntry, TransactionLogEntryId, TransactionLogStore, TransactionPurpose,
    TrustedConsentClock, UnixTimestamp, WalletExecutionAuthorization, WalletExecutionFence,
    WalletExecutionGeneration, WalletExecutionKind,
};

use crate::{FlowError, FlowErrorReason};

struct Fence {
    generation: WalletExecutionGeneration,
    reserved: Cell<bool>,
    completed: Cell<bool>,
}

impl WalletExecutionFence for Fence {
    fn execution_generation(
        &self,
        _: &NonEmptyIdentifier,
        _: WalletExecutionKind,
    ) -> Result<WalletExecutionGeneration, WalletExecutionError> {
        Ok(self.generation)
    }

    fn reserve_execution(
        &self,
        authorization: &WalletExecutionAuthorization,
    ) -> Result<(), WalletExecutionError> {
        if authorization.generation() != self.generation {
            return Err(WalletExecutionError::new(Reason::StaleAuthority));
        }
        if self.reserved.replace(true) {
            return Err(WalletExecutionError::new(Reason::Replay));
        }
        Ok(())
    }

    fn finish_execution(
        &self,
        _: &WalletExecutionAuthorization,
    ) -> Result<(), WalletExecutionError> {
        self.completed.set(true);
        Ok(())
    }
}

struct Clock(Cell<UnixTimestamp>);

impl TrustedConsentClock for Clock {
    fn now(&self) -> UnixTimestamp {
        self.0.get()
    }
}

#[test]
fn stale_or_repeated_presentation_cannot_reach_transport() -> PresentationExecutionResult<()> {
    let fence = fence(2)?;
    let clock = Clock(Cell::new(time(3)?));
    let called = Cell::new(0_u8);
    let dispatch = |_| {
        assert!(
            fence.reserved.get(),
            "durable authorization precedes transport"
        );
        assert!(!fence.completed.get());
        called.set(called.get().checked_add(1).ok_or_else(refused)?);
        Ok(())
    };
    assert_eq!(
        dispatch_at_generation(
            &fence,
            &authorization(1)?,
            &clock,
            time(1)?,
            time(10)?,
            dispatch
        ),
        Err(PresentationExecutionError {
            reason: PresentationExecutionErrorReason::ExecutionRefused,
        })
    );
    assert_eq!(called.get(), 0);
    dispatch_at_generation(
        &fence,
        &authorization(2)?,
        &clock,
        time(1)?,
        time(10)?,
        dispatch,
    )?;
    assert!(!fence.completed.get());
    assert_eq!(
        dispatch_at_generation(
            &fence,
            &authorization(2)?,
            &clock,
            time(1)?,
            time(10)?,
            dispatch
        ),
        Err(refused())
    );
    assert_eq!(called.get(), 1);
    Ok(())
}

#[test]
fn ambiguous_dispatch_keeps_authorization_unresolved() -> PresentationExecutionResult<()> {
    let fence = fence(1)?;
    let clock = Clock(Cell::new(time(3)?));
    let authorization = authorization(1)?;
    assert_eq!(
        dispatch_at_generation(
            &fence,
            &authorization,
            &clock,
            time(1)?,
            time(10)?,
            |_| Err::<(), _>(FlowError::new(FlowErrorReason::InvalidTransition).into())
        ),
        Err(PresentationExecutionError {
            reason: PresentationExecutionErrorReason::Flow(FlowErrorReason::InvalidTransition),
        })
    );
    assert!(fence.reserved.get());
    assert!(!fence.completed.get());
    clock.0.set(time(10)?);
    assert_eq!(
        dispatch_at_generation(&fence, &authorization, &clock, time(1)?, time(10)?, |_| Ok(
            ()
        )),
        Err(PresentationExecutionError {
            reason: PresentationExecutionErrorReason::Flow(
                FlowErrorReason::PresentationConsentExpired,
            ),
        })
    );
    assert!(!fence.completed.get());
    Ok(())
}

#[test]
fn expiration_or_clock_rollback_after_reservation_skips_transport(
) -> PresentationExecutionResult<()> {
    struct ClockDuringReservation<'a> {
        fence: &'a Fence,
        before: UnixTimestamp,
        after: UnixTimestamp,
    }

    impl TrustedConsentClock for ClockDuringReservation<'_> {
        fn now(&self) -> UnixTimestamp {
            if self.fence.reserved.get() {
                self.after
            } else {
                self.before
            }
        }
    }

    for after in [time(10)?, time(2)?] {
        let fence = fence(1)?;
        let clock = ClockDuringReservation {
            fence: &fence,
            before: time(3)?,
            after,
        };
        let transport_called = Cell::new(false);
        assert_eq!(
            dispatch_at_generation(
                &fence,
                &authorization(1)?,
                &clock,
                time(1)?,
                time(10)?,
                |_| {
                    transport_called.set(true);
                    Ok(())
                }
            ),
            Err(PresentationExecutionError {
                reason: PresentationExecutionErrorReason::Flow(
                    FlowErrorReason::PresentationConsentExpired,
                ),
            })
        );
        assert!(fence.reserved.get());
        assert!(fence.completed.get());
        assert!(!transport_called.get());
    }
    Ok(())
}

#[test]
fn audit_append_replays_only_the_exact_completed_record() -> PresentationExecutionResult<()> {
    let fence = fence(1)?;
    let authorization = authorization(1)?;
    fence
        .reserve_execution(&authorization)
        .map_err(|_| refused())?;
    let mut receipt = DispatchedPresentation {
        output: (),
        authorization,
        audited: false,
        entry: TransactionLogEntry {
            id: TransactionLogEntryId::try_from("operation-1").map_err(|_| audit_rejected())?,
            purpose: TransactionPurpose::Presentation,
            relying_party_id: Some(
                NonEmptyIdentifier::try_from("verifier").map_err(|_| audit_rejected())?,
            ),
            disclosed_attributes: Vec::new(),
            occurred_at: time(4)?,
            sequence: 0,
            previous_entry_hash: [0; 32],
            entry_hash: [0; 32],
        },
    };
    let mut log = Log {
        entry: None,
        lose_response: true,
        reject: true,
    };
    assert_eq!(
        receipt.output(),
        Err(PresentationExecutionError {
            reason: PresentationExecutionErrorReason::AuditRejected,
        })
    );
    assert_eq!(
        receipt.complete_audit(&fence, &mut log),
        Err(audit_rejected())
    );
    assert_eq!(receipt.output(), Err(audit_rejected()));
    assert!(!fence.completed.get());
    log.reject = false;
    receipt.complete_audit(&fence, &mut log)?;
    assert_eq!(receipt.output(), Ok(&()));
    assert!(fence.completed.get());
    receipt.complete_audit(&fence, &mut log)?;
    let record = log.entry.as_mut().ok_or_else(audit_rejected)?;
    assert_eq!(record.sequence, 1);
    record.occurred_at = time(5)?;
    assert_eq!(
        receipt.complete_audit(&fence, &mut log),
        Err(audit_rejected())
    );
    Ok(())
}

struct Log {
    entry: Option<TransactionLogEntry>,
    lose_response: bool,
    reject: bool,
}

impl TransactionLogStore for Log {
    fn transaction_log_head(&self) -> StorageResult<(u64, [u8; 32])> {
        Ok(self
            .entry
            .as_ref()
            .map_or((0, [0; 32]), |entry| (entry.sequence, entry.entry_hash)))
    }

    fn append_transaction_log_entry(&mut self, entry: TransactionLogEntry) -> StorageResult<()> {
        if self.reject {
            return Err(StorageError::new(StorageErrorReason::WriteRejected));
        }
        assert!(self.entry.is_none());
        self.entry = Some(entry);
        if self.lose_response {
            return Err(StorageError::new(StorageErrorReason::WriteRejected));
        }
        Ok(())
    }

    fn get_transaction_log_entry(
        &self,
        id: &TransactionLogEntryId,
    ) -> StorageResult<TransactionLogEntry> {
        self.entry
            .as_ref()
            .filter(|entry| &entry.id == id)
            .cloned()
            .ok_or_else(|| StorageError::new(StorageErrorReason::RecordNotFound))
    }
}

fn authorization(value: u8) -> PresentationExecutionResult<WalletExecutionAuthorization> {
    WalletExecutionAuthorization::new(
        NonEmptyIdentifier::try_from("wallet").map_err(|_| refused())?,
        WalletExecutionGeneration::new([value; 32]).map_err(|_| refused())?,
        WalletExecutionKind::Presentation,
        [0x21; 32],
        [0x22; 32],
    )
    .map_err(|_| refused())
}

fn fence(value: u8) -> PresentationExecutionResult<Fence> {
    Ok(Fence {
        generation: WalletExecutionGeneration::new([value; 32]).map_err(|_| refused())?,
        reserved: Cell::new(false),
        completed: Cell::new(false),
    })
}

fn time(seconds: i64) -> PresentationExecutionResult<UnixTimestamp> {
    UnixTimestamp::from_seconds(seconds).map_err(|_| refused())
}

#[cfg(not(target_arch = "wasm32"))]
#[path = "presentation_reconciliation_http_tests.rs"]
mod http_reconciliation;
