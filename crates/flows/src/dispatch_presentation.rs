// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Serialize presentation dispatch with durable reservation and live authority.

use core::ops::Range;

use reallyme_wallet_consent::TrustedConsentClock;
use reallyme_wallet_lifecycle::{WalletExecutionAuthorization, WalletExecutionFence};
use reallyme_wallet_types::UnixTimestamp;

use crate::FlowErrorReason;

use super::{
    journal, refused, DispatchedPresentation, PendingPresentation, PresentationDispatch,
    PresentationExecutionError, PresentationExecutionErrorReason, PresentationExecutionResult,
    PresentationReconciliationJournal,
};

pub(super) enum PresentationReservation<'a> {
    Fenced(&'a dyn WalletExecutionFence),
    Recoverable(&'a dyn PresentationReconciliationJournal),
}

impl PresentationReservation<'_> {
    fn fence(&self) -> &dyn WalletExecutionFence {
        match self {
            Self::Fenced(fence) => *fence,
            Self::Recoverable(journal) => *journal,
        }
    }
}

pub(super) fn dispatch_and_record<T>(
    mut pending: PendingPresentation,
    reservation: PresentationReservation<'_>,
    clock: &dyn TrustedConsentClock,
    window: Range<UnixTimestamp>,
    authorize: impl FnOnce(
        &WalletExecutionAuthorization,
        UnixTimestamp,
    ) -> PresentationExecutionResult<Option<UnixTimestamp>>,
    transport: impl FnOnce(&WalletExecutionAuthorization, &str) -> PresentationExecutionResult<T>,
) -> PresentationExecutionResult<PresentationDispatch<T>> {
    let fence = reservation.fence();
    let output = dispatch_at_generation(
        fence,
        &pending.authorization,
        clock,
        &window,
        |started_at| {
            pending.entry.occurred_at = started_at;
            match &reservation {
                PresentationReservation::Fenced(fence) => fence
                    .reserve_execution(&pending.authorization)
                    .map_err(|_| refused()),
                PresentationReservation::Recoverable(journal) => journal::reserve(
                    *journal,
                    &pending.authorization,
                    &pending.endpoint,
                    &pending.entry,
                ),
            }
        },
        |checked_at| {
            let authorized = (|| {
                let approval_expiry = authorize(&pending.authorization, checked_at)?;
                let dispatch_time = clock.now();
                if dispatch_time < checked_at
                    || !window.contains(&dispatch_time)
                    || approval_expiry.is_some_and(|expiry| dispatch_time >= expiry)
                {
                    return Err(expired());
                }
                Ok(())
            })();
            if let Err(error) = authorized {
                // Acknowledged reservation, but no transport ran. This process
                // can close the attempt without inferring a verifier result.
                fence
                    .finish_execution(&pending.authorization)
                    .map_err(|_| refused())?;
                return Err(error);
            }
            Ok(transport(&pending.authorization, &pending.endpoint))
        },
    )?;
    Ok(match output {
        Ok(output) => PresentationDispatch::Accepted(DispatchedPresentation {
            output,
            entry: pending.entry,
            authorization: pending.authorization,
            audited: false,
        }),
        Err(error) => PresentationDispatch::Uncertain(pending, error),
    })
}

pub(super) fn dispatch_at_generation<T>(
    fence: &dyn WalletExecutionFence,
    authorization: &WalletExecutionAuthorization,
    clock: &dyn TrustedConsentClock,
    window: &Range<UnixTimestamp>,
    reserve: impl FnOnce(UnixTimestamp) -> PresentationExecutionResult<()>,
    dispatch: impl FnOnce(UnixTimestamp) -> PresentationExecutionResult<T>,
) -> PresentationExecutionResult<T> {
    let checked_at = clock.now();
    if !window.contains(&checked_at) {
        return Err(expired());
    }
    // A transport or cleanup is never authorized by an ambiguous commit reply.
    reserve(checked_at)?;
    let sent_at = clock.now();
    if sent_at < checked_at || !window.contains(&sent_at) {
        // No transport ran, so the authority can resolve this reservation.
        fence
            .finish_execution(authorization)
            .map_err(|_| refused())?;
        return Err(expired());
    }
    dispatch(sent_at)
}

const fn expired() -> PresentationExecutionError {
    PresentationExecutionError::new(PresentationExecutionErrorReason::Flow(
        FlowErrorReason::PresentationConsentExpired,
    ))
}
