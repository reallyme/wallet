// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Execute holder-scoped grant operations independently of receipt history.

use reallyme_wallet_lifecycle::WalletLifecycleState;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::{
    wallet_consent_grant::{
        decode_create_wallet_consent_grant_request, decode_list_wallet_consent_grants_request,
        decode_withdraw_wallet_consent_grant_request, encode_list_wallet_consent_grants_response,
        encode_wallet_consent_grant_mutation_response, encode_wallet_consent_grant_terms,
        validate_wallet_consent_grant_record,
    },
    ProtoResult,
};
use reallyme_wallet_storage::{
    WalletConsentGrantAccess as Access, WalletConsentGrantAuthorization, WalletConsentGrantResult,
    WalletConsentGrantStore, WalletConsentGrantTransaction,
};
use reallyme_wallet_types::{NonEmptyIdentifier, UnixTimestamp};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use pb::list_wallet_consent_grants_response::Outcome as ListOutcome;
use pb::wallet_consent_grant_mutation_response::Outcome as MutationOutcome;
use pb::WalletConsentGrantErrorReason as Reason;

const INITIAL_REVISION: u64 = 1;

/// Create or recover a current grant in the host-selected Wallet Instance.
/// The store authenticates fresh holder approval for the complete request.
pub fn execute_create_wallet_consent_grant_v1(
    wallet: &NonEmptyIdentifier,
    store: &mut impl WalletConsentGrantStore,
    request: &[u8],
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    let Ok(request) = decode_create_wallet_consent_grant_request(request) else {
        return mutation_failure(Reason::InvalidRequest);
    };
    execute_mutation(wallet, store, Access::Create(&request), |tx, authority| {
        create_grant(tx, authority, &request)
    })
}

/// Return one bounded page of the current holder's grant state.
/// Scope and cursor authorization remain live through response release.
pub fn execute_list_wallet_consent_grants_v1(
    wallet: &NonEmptyIdentifier,
    store: &mut impl WalletConsentGrantStore,
    request: &[u8],
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    let Ok(request) = decode_list_wallet_consent_grants_request(request) else {
        return list_failure(Reason::InvalidRequest);
    };
    let result = store.transact_consent_grants(wallet, |tx| {
        let authority = authorize(tx, wallet, Access::List)?;
        let page = tx.list_grants(&authority, &request)?;
        if u32::try_from(page.records.len()).map_err(|_| Reason::Unavailable)? > request.page_size
            || (!page.next_cursor.is_empty()
                && request.cursor.as_slice() == page.next_cursor.as_slice())
        {
            return Err(Reason::Unavailable.into());
        }
        let grants = page
            .records
            .iter()
            .map(|row| {
                validate_bound_record(row, &authority, None)?;
                summary(row, authority.observed_at)
            })
            .collect::<WalletConsentGrantResult<Vec<_>>>()?;
        let page = pb::WalletConsentGrantPage::default()
            .with_grants(grants)
            .with_next_cursor(page.next_cursor.to_vec());
        encode_list_wallet_consent_grants_response(
            &pb::ListWalletConsentGrantsResponse::default().with_outcome(ListOutcome::from(page)),
        )
        .map_err(|_| Reason::Unavailable.into())
    });
    match result {
        Ok(wire) => Ok(wire),
        Err(error) => list_failure(error.reason),
    }
}

/// Durably withdraw the exact current grant and preserve prior receipt evidence.
pub fn execute_withdraw_wallet_consent_grant_v1(
    wallet: &NonEmptyIdentifier,
    store: &mut impl WalletConsentGrantStore,
    request: &[u8],
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    let Ok(request) = decode_withdraw_wallet_consent_grant_request(request) else {
        return mutation_failure(Reason::InvalidRequest);
    };
    execute_mutation(
        wallet,
        store,
        Access::Withdraw(&request),
        |tx, authority| withdraw_grant(tx, authority, &request),
    )
}

/// Require a current grant as an additional fenced condition of a live use.
/// Supply the current authenticated transaction's terms. The effect callback
/// performs its first write synchronously under this fence.
/// A grant does not replace request-bound authorization or holder approval.
pub fn with_active_wallet_consent_grant<T>(
    wallet: &NonEmptyIdentifier,
    store: &mut impl WalletConsentGrantStore,
    grant_id: &[u8; 32],
    terms: &pb::WalletConsentGrantTerms,
    use_grant: impl FnOnce() -> WalletConsentGrantResult<T>,
) -> WalletConsentGrantResult<T> {
    if *grant_id == [0; 32] {
        return Err(Reason::InvalidRequest.into());
    }
    encode_wallet_consent_grant_terms(terms).map_err(|_| Reason::InvalidRequest)?;
    store.transact_consent_grants(wallet, |tx| {
        let authority = authorize(tx, wallet, Access::Use { grant_id, terms })?;
        let record = read_grant(tx, &authority, grant_id)?.ok_or(Reason::NotFound)?;
        if record.terms.as_option() != Some(terms) {
            return Err(Reason::BindingMismatch.into());
        }
        let now = tx.recheck_grant_use(&authority)?;
        if now < authority.observed_at {
            return Err(Reason::Unavailable.into());
        }
        if grant_state(&record, now)? != pb::WalletConsentGrantState::Active {
            return Err(Reason::NotActive.into());
        }
        use_grant()
    })
}

fn execute_mutation(
    wallet: &NonEmptyIdentifier,
    store: &mut impl WalletConsentGrantStore,
    access: Access<'_>,
    mutate: impl FnOnce(
        &mut dyn WalletConsentGrantTransaction,
        &WalletConsentGrantAuthorization,
    ) -> WalletConsentGrantResult<pb::WalletConsentGrantSummary>,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    let result = store.transact_consent_grants(wallet, |tx| {
        let authority = authorize(tx, wallet, access)?;
        let summary = mutate(tx, &authority)?;
        encode_wallet_consent_grant_mutation_response(
            &pb::WalletConsentGrantMutationResponse::default()
                .with_outcome(MutationOutcome::from(summary)),
        )
        .map_err(|_| Reason::Unavailable.into())
    });
    match result {
        Ok(wire) => Ok(wire),
        Err(error) => mutation_failure(error.reason),
    }
}

fn authorize(
    tx: &mut dyn WalletConsentGrantTransaction,
    wallet: &NonEmptyIdentifier,
    access: Access<'_>,
) -> WalletConsentGrantResult<WalletConsentGrantAuthorization> {
    let lifecycle = tx.wallet_lifecycle()?;
    if lifecycle.wallet_instance_id() != wallet {
        return Err(Reason::BindingMismatch.into());
    }
    // Suspension may prevent new consent or its use. A holder can still see
    // and withdraw grants before a later reactivation.
    match (lifecycle.state(), &access) {
        (WalletLifecycleState::Active, _)
        | (WalletLifecycleState::Suspended, Access::List | Access::Withdraw(_)) => {}
        _ => return Err(Reason::Denied.into()),
    }
    let authority = tx.authorize(access)?;
    if &authority.wallet_instance_id != wallet {
        return Err(Reason::BindingMismatch.into());
    }
    if authority.holder_scope_sha256 == [0; 32]
        || authority.authorization_scope_sha256 == [0; 32]
        || authority.observed_at.as_seconds() == 0
    {
        return Err(Reason::Unavailable.into());
    }
    Ok(authority)
}

fn create_grant(
    tx: &mut dyn WalletConsentGrantTransaction,
    authority: &WalletConsentGrantAuthorization,
    request: &pb::CreateWalletConsentGrantRequest,
) -> WalletConsentGrantResult<pb::WalletConsentGrantSummary> {
    let terms = request.terms.as_option().ok_or(Reason::InvalidRequest)?;
    if let Some(original) = read_grant(tx, authority, &request.grant_id)? {
        if original.terms.as_option() != Some(terms) {
            return Err(Reason::IdempotencyConflict.into());
        }
        return summary(&original, authority.observed_at);
    }
    let record = pb::WalletConsentGrantRecord::default()
        .with_wallet_instance_id(authority.wallet_instance_id.as_str())
        .with_holder_scope_sha256(authority.holder_scope_sha256.to_vec())
        .with_grant_id(request.grant_id.clone())
        .with_terms(terms.clone())
        .with_revision(INITIAL_REVISION)
        .with_granted_at_unix(authority.observed_at.as_seconds());
    validate_wallet_consent_grant_record(&record).map_err(|_| Reason::InvalidRequest)?;
    let summary = summary(&record, authority.observed_at)?;
    tx.insert_grant(&record)?;
    Ok(summary)
}

fn withdraw_grant(
    tx: &mut dyn WalletConsentGrantTransaction,
    authority: &WalletConsentGrantAuthorization,
    request: &pb::WithdrawWalletConsentGrantRequest,
) -> WalletConsentGrantResult<pb::WalletConsentGrantSummary> {
    let original = read_grant(tx, authority, &request.grant_id)?.ok_or(Reason::NotFound)?;
    let next = request
        .expected_revision
        .checked_add(1)
        .ok_or(Reason::RevisionConflict)?;
    if original.withdrawn_at_unix.is_some() {
        if !bool::from(
            original
                .withdrawal_idempotency_key
                .as_slice()
                .ct_eq(&request.idempotency_key),
        ) {
            return Err(Reason::IdempotencyConflict.into());
        }
        if next != original.revision {
            return Err(Reason::RevisionConflict.into());
        }
        return summary(&original, authority.observed_at);
    }
    if original.revision != request.expected_revision {
        return Err(Reason::RevisionConflict.into());
    }
    let replacement = original
        .clone()
        .with_revision(next)
        .with_withdrawn_at_unix(authority.observed_at.as_seconds())
        .with_withdrawal_idempotency_key(request.idempotency_key.clone());
    validate_wallet_consent_grant_record(&replacement).map_err(|_| Reason::Unavailable)?;
    let summary = summary(&replacement, authority.observed_at)?;
    tx.replace_grant(&original, &replacement)?;
    Ok(summary)
}

fn read_grant(
    tx: &mut dyn WalletConsentGrantTransaction,
    authority: &WalletConsentGrantAuthorization,
    grant_id: &[u8],
) -> WalletConsentGrantResult<Option<pb::WalletConsentGrantRecord>> {
    let record = tx.read_grant(authority, grant_id)?;
    if let Some(row) = record.as_ref() {
        validate_bound_record(row, authority, Some(grant_id))?;
    }
    Ok(record)
}

fn validate_bound_record(
    record: &pb::WalletConsentGrantRecord,
    authority: &WalletConsentGrantAuthorization,
    grant_id: Option<&[u8]>,
) -> WalletConsentGrantResult<()> {
    validate_wallet_consent_grant_record(record).map_err(|_| Reason::Unavailable)?;
    if record.wallet_instance_id.as_str() != authority.wallet_instance_id.as_str()
        || !bool::from(
            record
                .holder_scope_sha256
                .as_slice()
                .ct_eq(&authority.holder_scope_sha256),
        )
        || grant_id.is_some_and(|expected| !bool::from(record.grant_id.as_slice().ct_eq(expected)))
    {
        return Err(Reason::BindingMismatch.into());
    }
    Ok(())
}

fn grant_state(
    record: &pb::WalletConsentGrantRecord,
    now: UnixTimestamp,
) -> WalletConsentGrantResult<pb::WalletConsentGrantState> {
    let now = now.as_seconds();
    let terms = record.terms.as_option().ok_or(Reason::Unavailable)?;
    if now < record.granted_at_unix
        || record
            .withdrawn_at_unix
            .is_some_and(|withdrawn| now < withdrawn)
    {
        return Err(Reason::Unavailable.into());
    }
    if record.withdrawn_at_unix.is_some() {
        return Ok(pb::WalletConsentGrantState::Withdrawn);
    }
    if now >= terms.valid_until_unix {
        return Ok(pb::WalletConsentGrantState::Expired);
    }
    Ok(pb::WalletConsentGrantState::Active)
}

fn summary(
    record: &pb::WalletConsentGrantRecord,
    now: UnixTimestamp,
) -> WalletConsentGrantResult<pb::WalletConsentGrantSummary> {
    let terms = record.terms.as_option().ok_or(Reason::Unavailable)?;
    let mut summary = pb::WalletConsentGrantSummary::default()
        .with_grant_id(record.grant_id.clone())
        .with_terms(terms.clone())
        .with_revision(record.revision)
        .with_granted_at_unix(record.granted_at_unix)
        .with_state(grant_state(record, now)?);
    summary.withdrawn_at_unix = record.withdrawn_at_unix;
    Ok(summary)
}

fn mutation_failure(reason: Reason) -> ProtoResult<Zeroizing<Vec<u8>>> {
    encode_wallet_consent_grant_mutation_response(
        &pb::WalletConsentGrantMutationResponse::default()
            .with_outcome(MutationOutcome::Error(reason.into())),
    )
}

fn list_failure(reason: Reason) -> ProtoResult<Zeroizing<Vec<u8>>> {
    encode_list_wallet_consent_grants_response(
        &pb::ListWalletConsentGrantsResponse::default()
            .with_outcome(ListOutcome::Error(reason.into())),
    )
}

#[cfg(test)]
#[path = "consent_grant_tests.rs"]
mod tests;
