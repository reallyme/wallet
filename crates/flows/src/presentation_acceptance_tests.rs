// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_openid4vp_wallet::WalletAuthorizationRequest;
use reallyme_wallet_consent::consent_request_transcript_digest;

use crate::presentation_execution::{
    presentation_invocation_input_commitment, ConfirmedPresentation, PendingPresentationInvocation,
    PresentationExecutionErrorReason, PresentationExecutionResult, PresentationInvocationDispatch,
};

use super::{
    begin_input, begin_presentation_invocation, fence, refused, reply, time, verified, wallet,
    Authority, Cell, Clock, Log, Lookup, Persistence, WalletExecutionAuthorization, OPERATION_ID,
    RECORD,
};

pub(super) fn fixture_acceptance(
    authorization: &WalletExecutionAuthorization,
) -> ConfirmedPresentation<()> {
    ConfirmedPresentation::new(
        *authorization.operation_id(),
        *authorization.input_commitment(),
        (),
    )
}

#[test]
fn mismatched_immediate_acceptance_preserves_the_submission_for_lookup(
) -> PresentationExecutionResult<()> {
    let request = verified("first")?;
    let request_digest =
        consent_request_transcript_digest(request.request()).map_err(|_| refused())?;
    let clock = Clock(Cell::new(time(12)?));
    let command = begin_input(RECORD, "age")?;
    for (wrong_operation, wrong_input) in [(1, 0), (0, 1)] {
        let fence = fence(1)?;
        let authority = Authority::default();
        authority.approved.set(true);
        let invocation = begin_presentation_invocation(
            &command,
            wallet()?,
            &request,
            &authority,
            &fence,
            &clock,
        )?;
        let decision = reply(invocation.consent_challenge(), Some(0))?;
        let mut lookup = Lookup { accepted: None };
        let dispatch = invocation.continue_and_dispatch(
            &decision,
            &mut Persistence::default(),
            |authorization, endpoint, body, invocation_binding| {
                let mut operation_id = *authorization.operation_id();
                let mut input_commitment = presentation_invocation_input_commitment(
                    &request_digest,
                    endpoint,
                    body,
                    invocation_binding,
                )?;
                assert_eq!(input_commitment, *authorization.input_commitment());
                lookup.accepted = Some(input_commitment);
                operation_id[0] ^= wrong_operation;
                input_commitment[0] ^= wrong_input;
                Ok(ConfirmedPresentation::new(
                    operation_id,
                    input_commitment,
                    (),
                ))
            },
        )?;
        assert!(matches!(
            dispatch,
            PresentationInvocationDispatch::Uncertain(_, error)
                if error.reason == PresentationExecutionErrorReason::AcceptanceBindingMismatch
        ));
        assert!(fence.reserved.get() && !fence.completed.get());

        let restored = PendingPresentationInvocation::restore_from_journal(
            &wallet()?,
            &OPERATION_ID,
            fence.journal.borrow().as_deref().ok_or_else(refused)?,
        )?;
        let mut audit = Log {
            entry: None,
            lose_response: false,
            reject: false,
        };
        assert!(restored
            .reconcile(&mut lookup, &fence, &mut audit)?
            .is_some());
        assert!(fence.completed.get() && audit.entry.is_some());
    }
    Ok(())
}

#[test]
fn lost_atomic_reservation_reply_keeps_original_journal_without_dispatch(
) -> PresentationExecutionResult<()> {
    let request = verified("first")?;
    let clock = Clock(Cell::new(time(12)?));
    let fence = fence(1)?;
    fence.lose_reservation_ack.set(true);
    let authority = Authority::default();
    authority.approved.set(true);
    let command = begin_input(RECORD, "age")?;
    let called = Cell::new(false);
    let transport = |_: &WalletExecutionAuthorization, _: &str, _: &[u8], _: &[u8; 32]| {
        called.set(true);
        Err(refused())
    };

    let invocation =
        begin_presentation_invocation(&command, wallet()?, &request, &authority, &fence, &clock)?;
    let decision = reply(invocation.consent_challenge(), Some(0))?;
    let result =
        invocation.continue_and_dispatch(&decision, &mut Persistence::default(), transport);
    assert!(matches!(
        result,
        Err(error) if error.reason == PresentationExecutionErrorReason::ReconciliationJournalRejected
    ));
    assert!(fence.reserved.get());
    assert!(!fence.completed.get() && !authority.dispatch_checked.get());
    let original = fence.journal.borrow().clone().ok_or_else(refused)?;
    let restored =
        PendingPresentationInvocation::restore_from_journal(&wallet()?, &OPERATION_ID, &original)?;
    let mut audit = Log {
        entry: None,
        lose_response: false,
        reject: false,
    };
    assert!(restored
        .reconcile(&mut Lookup { accepted: None }, &fence, &mut audit)?
        .is_none());

    // Even if consent is checked again, the existing operation cannot acquire
    // fresh execution authority or replace its original recovery context.
    fence.lose_reservation_ack.set(false);
    let retry =
        begin_presentation_invocation(&command, wallet()?, &request, &authority, &fence, &clock)?;
    let result = retry.continue_and_dispatch(&decision, &mut Persistence::default(), transport);
    assert!(matches!(result, Err(error) if error == refused()));
    assert_eq!(
        fence
            .journal
            .borrow()
            .as_ref()
            .map(|bytes| bytes.as_slice()),
        Some(original.as_slice())
    );
    assert!(!called.get() && !fence.completed.get() && audit.entry.is_none());
    Ok(())
}
