// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Convert authenticated provider results at the inventory listing boundary.

use core::num::NonZeroU16;

use reallyme_wallet_lifecycle::{ensure_wallet_operation_allowed, WalletOperation};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::convert::{
    credential_format_from_proto, credential_status_from_proto, unix_timestamp_from_proto,
    wallet_lifecycle_record_from_proto,
};
use reallyme_wallet_proto_codec::credential_inventory_list::credential_inventory_expiry_window_from_proto;
use reallyme_wallet_runtime::{
    CredentialInventoryAuthorization, CredentialInventoryListError,
    CredentialInventoryListErrorReason as Reason, CredentialInventoryListPage,
    CredentialInventoryListRow, RecordRevision,
};
use reallyme_wallet_types::{
    CredentialInventoryExpiryWindow, CredentialRecordId, KeyHandleId, NonEmptyIdentifier,
    UnixTimestamp,
};
use zeroize::Zeroizing;

type ListResult<T> = Result<T, CredentialInventoryListError>;

pub(crate) fn read_time(
    response: &pb::ReadTrustedTimeProviderResponse,
) -> ListResult<UnixTimestamp> {
    let unavailable = || CredentialInventoryListError {
        reason: Reason::ProviderUnavailable,
    };
    unix_timestamp_from_proto(response.observed_at.as_option().ok_or_else(unavailable)?)
        .map_err(|_| unavailable())
}

pub(crate) fn read_lifecycle(
    wallet: &NonEmptyIdentifier,
    response: &pb::GetWalletLifecycleProviderResponse,
) -> ListResult<()> {
    let record = response.record.as_option().ok_or_else(invalid)?;
    require_wallet(wallet, record.wallet_instance_id.as_str())?;
    let record = wallet_lifecycle_record_from_proto(record).map_err(|_| invalid())?;
    if !response
        .revision
        .as_option()
        .is_some_and(|revision| revision.value != 0)
    {
        return Err(invalid());
    }
    ensure_wallet_operation_allowed(&record, WalletOperation::ReadWalletRecords).map_err(|_| {
        CredentialInventoryListError {
            reason: Reason::AuthorizationDenied,
        }
    })
}

pub(crate) fn read_authorization(
    wallet: &NonEmptyIdentifier,
    response: &pb::AuthorizeInventoryListProviderResponse,
) -> ListResult<CredentialInventoryAuthorization> {
    require_wallet(wallet, response.wallet_instance_id.as_str())?;
    let holder = KeyHandleId::new(response.holder_key_handle_id.as_str().to_owned())
        .map_err(|_| invalid())?;
    let scope = Zeroizing::new(
        <[u8; 32]>::try_from(response.grant_scope.as_slice()).map_err(|_| invalid())?,
    );
    let deadline = unix_timestamp_from_proto(response.valid_until.as_option().ok_or_else(invalid)?)
        .map_err(|_| invalid())?;
    CredentialInventoryAuthorization::new(holder, scope, deadline)
}

pub(crate) fn read_page(
    wallet: &NonEmptyIdentifier,
    limit: NonZeroU16,
    local_status: Option<pb::CredentialLifecycleStatus>,
    expiry_window: Option<CredentialInventoryExpiryWindow>,
    response: &mut pb::ReadInventoryPageProviderResponse,
) -> ListResult<CredentialInventoryListPage> {
    require_wallet(wallet, response.wallet_instance_id.as_str())?;
    if response.storage_profile.as_known()
        != Some(pb::CredentialInventoryStorageProfile::FullRecordLocalV1)
    {
        return Err(CredentialInventoryListError {
            reason: Reason::ProviderUnavailable,
        });
    }
    require_applied_selector(local_status.map(Into::into), response.applied_local_status)?;
    let applied_expiry_window = response
        .applied_expiry_window
        .as_option()
        .map(credential_inventory_expiry_window_from_proto)
        .transpose()
        .map_err(|_| invalid())?;
    require_applied_selector(expiry_window, applied_expiry_window)?;
    if response.rows.len() > usize::from(limit.get()) {
        return Err(invalid());
    }
    let rows = core::mem::take(&mut response.rows)
        .into_iter()
        .map(read_row)
        .collect::<ListResult<_>>()?;
    Ok(CredentialInventoryListPage {
        generation: RecordRevision::new(response.generation),
        rows,
        has_more: response.has_more,
    })
}

fn require_applied_selector<T: PartialEq>(
    requested: Option<T>,
    applied: Option<T>,
) -> ListResult<()> {
    match (requested, applied) {
        (Some(_), None) => Err(CredentialInventoryListError {
            reason: Reason::SelectorUnsupported,
        }),
        (expected, actual) if expected != actual => Err(invalid()),
        _ => Ok(()),
    }
}

fn read_row(row: pb::InventoryPageProviderRow) -> ListResult<CredentialInventoryListRow> {
    let summary = row.summary.as_option().ok_or_else(invalid)?;
    Ok(CredentialInventoryListRow {
        id: CredentialRecordId::try_from(summary.credential_id.as_str()).map_err(|_| invalid())?,
        holder: KeyHandleId::new(row.holder_key_handle_id.as_str().to_owned())
            .map_err(|_| invalid())?,
        format: credential_format_from_proto(summary.format.as_known().ok_or_else(invalid)?)
            .map_err(|_| invalid())?,
        status: credential_status_from_proto(summary.status.as_known().ok_or_else(invalid)?)
            .map_err(|_| invalid())?,
        received_at: unix_timestamp_from_proto(
            summary.received_at.as_option().ok_or_else(invalid)?,
        )
        .map_err(|_| invalid())?,
        issuer_valid_until: summary
            .issuer_valid_until
            .as_option()
            .map(unix_timestamp_from_proto)
            .transpose()
            .map_err(|_| invalid())?,
    })
}

fn require_wallet(expected: &NonEmptyIdentifier, actual: &str) -> ListResult<()> {
    if actual != expected.as_str() {
        return Err(CredentialInventoryListError {
            reason: Reason::AuthorizationDenied,
        });
    }
    Ok(())
}

fn invalid() -> CredentialInventoryListError {
    CredentialInventoryListError {
        reason: Reason::ProviderInvalidResponse,
    }
}
