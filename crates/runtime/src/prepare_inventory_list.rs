// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validate a scoped inventory page and keep it private until authorization completes.

use core::num::NonZeroU16;

use buffa::MessageField;
use crypto_aes256_gcm_siv::Aes256GcmSivNonce;
use crypto_csprng::SecureRandom;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::{
    convert::{credential_format_to_proto, credential_status_to_proto, unix_timestamp_to_proto},
    credential_inventory_list::{
        credential_inventory_expiry_window_from_proto, credential_inventory_query,
    },
};
use reallyme_wallet_storage::{CredentialInventoryListPage, CredentialInventoryPageQuery};
use reallyme_wallet_types::{
    CredentialFormat, CredentialInventoryExpiryWindow, CredentialStatus, NonEmptyIdentifier,
    UnixTimestamp,
};

use crate::inventory_list_cursor::{generate_cursor_nonce, Cursor, CursorScope, CursorWindow};
use crate::list_credential_inventory::{failure, ListResult};
use crate::{
    CredentialInventoryAuthorization, CredentialInventoryCursorKey,
    CredentialInventoryListErrorReason as Reason,
};

/// A validated holder-scoped query that can be held across a provider turn.
pub struct CredentialInventoryListPlan {
    wallet: NonEmptyIdentifier,
    authorization: CredentialInventoryAuthorization,
    limit: NonZeroU16,
    format: Option<CredentialFormat>,
    revoked_only: bool,
    expiry_window: Option<CredentialInventoryExpiryWindow>,
    cursor: Option<Cursor>,
    observed_at: UnixTimestamp,
}

impl CredentialInventoryListPlan {
    /// Derive the exact query after the adapter checks the bound Wallet lifecycle.
    pub fn new(
        wallet: NonEmptyIdentifier,
        authorization: CredentialInventoryAuthorization,
        request: &pb::ListCredentialSummariesRequest,
        observed_at: UnixTimestamp,
        key: &CredentialInventoryCursorKey,
    ) -> ListResult<Self> {
        authorization.require_current(observed_at)?;
        let (limit, format) = credential_inventory_query(request)
            .map_err(|_| failure(Reason::ProviderInvalidResponse))?;
        let revoked_only = request.local_status.is_some();
        let expiry_window = request
            .expiry_window
            .as_option()
            .map(credential_inventory_expiry_window_from_proto)
            .transpose()
            .map_err(|_| failure(Reason::ProviderInvalidResponse))?;
        let scope = CursorScope {
            wallet: &wallet,
            authorization: &authorization,
            limit,
            format,
            revoked_only,
            expiry_window,
        };
        let cursor = if request.cursor.is_empty() {
            None
        } else {
            Some(key.open(&scope, &request.cursor, observed_at)?)
        };
        Ok(Self {
            wallet,
            authorization,
            limit,
            format,
            revoked_only,
            expiry_window,
            cursor,
            observed_at,
        })
    }

    /// The local status required in this authorized page, if specified.
    #[must_use]
    pub const fn local_status(&self) -> Option<pb::CredentialLifecycleStatus> {
        if self.revoked_only {
            Some(pb::CredentialLifecycleStatus::Revoked)
        } else {
            None
        }
    }

    /// Fixed issuer-expiry bounds requested for this authorized snapshot.
    #[must_use]
    pub const fn expiry_window(&self) -> Option<CredentialInventoryExpiryWindow> {
        self.expiry_window
    }

    /// Borrow the query to send to the Wallet-bound inventory store.
    #[must_use]
    pub fn query(&self) -> CredentialInventoryPageQuery<'_> {
        CredentialInventoryPageQuery {
            holder: &self.authorization.holder,
            format: self.format,
            limit: self.limit,
            after: self.cursor.as_ref().map(|cursor| &cursor.after),
            generation: self.cursor.as_ref().map(|cursor| cursor.generation),
        }
    }

    /// Validate the provider page and obtain entropy before rechecking authority.
    pub fn hold_page<'a>(
        self,
        page: CredentialInventoryListPage,
        random: impl FnOnce() -> &'a mut dyn SecureRandom,
    ) -> ListResult<PendingCredentialInventoryPage> {
        validate_provider_page(&self.query(), &page, self.revoked_only, self.expiry_window)?;
        let nonce = if page.has_more {
            Some(generate_cursor_nonce(random())?)
        } else {
            None
        };
        Ok(PendingCredentialInventoryPage {
            plan: self,
            page,
            nonce,
        })
    }
}

/// A page whose summaries are available only after the adapter refreshes authority.
pub struct PendingCredentialInventoryPage {
    plan: CredentialInventoryListPlan,
    page: CredentialInventoryListPage,
    nonce: Option<Aes256GcmSivNonce>,
}

impl PendingCredentialInventoryPage {
    /// Reject clock rollback or expiry before requesting fresh host authority.
    pub fn require_preliminary_authority(&self, observed: UnixTimestamp) -> ListResult<()> {
        if observed < self.plan.observed_at {
            return Err(failure(Reason::ProviderUnavailable));
        }
        self.plan.authorization.require_current(observed)
    }

    /// Release the page after the adapter obtains a live grant, rechecks the
    /// bound Wallet lifecycle, and observes trusted time after those checks.
    pub fn finish(
        self,
        current: CredentialInventoryAuthorization,
        observed: UnixTimestamp,
        completed: UnixTimestamp,
        key: &CredentialInventoryCursorKey,
    ) -> ListResult<pb::CredentialInventoryPage> {
        self.require_preliminary_authority(observed)?;
        if completed < observed {
            return Err(failure(Reason::ProviderUnavailable));
        }
        let authorization = &self.plan.authorization;
        authorization.require_current(completed)?;
        current.require_current(completed)?;
        if current.holder != authorization.holder || current.scope != authorization.scope {
            return Err(failure(Reason::AuthorizationDenied));
        }
        let window = match &self.plan.cursor {
            Some(cursor) => cursor.window,
            None => CursorWindow::start(self.plan.observed_at, authorization.valid_until)?,
        }
        .tighten(current.valid_until);
        window.require_current(completed)?;

        let mut response = pb::CredentialInventoryPage::default();
        if let Some(nonce) = self.nonce {
            let scope = CursorScope {
                wallet: &self.plan.wallet,
                authorization,
                limit: self.plan.limit,
                format: self.plan.format,
                revoked_only: self.plan.revoked_only,
                expiry_window: self.plan.expiry_window,
            };
            let last = self
                .page
                .rows
                .last()
                .ok_or_else(|| failure(Reason::ProviderInvalidResponse))?;
            response.next_cursor =
                key.seal(&scope, window, self.page.generation, &last.id, nonce)?;
        }
        for row in self.page.rows {
            response.summaries.push(pb::CredentialInventorySummary {
                credential_id: row.id.as_str().into(),
                format: credential_format_to_proto(row.format).into(),
                status: credential_status_to_proto(row.status).into(),
                received_at: MessageField::some(unix_timestamp_to_proto(row.received_at)),
                issuer_valid_until: row.issuer_valid_until.map(unix_timestamp_to_proto).into(),
            });
        }
        Ok(response)
    }
}

fn validate_provider_page(
    query: &CredentialInventoryPageQuery<'_>,
    page: &CredentialInventoryListPage,
    revoked_only: bool,
    expiry_window: Option<CredentialInventoryExpiryWindow>,
) -> ListResult<()> {
    if query
        .generation
        .is_some_and(|expected| expected != page.generation)
    {
        return Err(failure(Reason::InventoryChanged));
    }
    let limit = usize::from(query.limit.get());
    if page.generation.value() == 0
        || page.rows.len() > limit
        || (page.has_more && page.rows.len() != limit)
        || (query.after.is_some() && page.rows.is_empty())
    {
        return Err(failure(Reason::ProviderInvalidResponse));
    }
    let mut previous = query.after;
    for row in &page.rows {
        if row.status == CredentialStatus::Deleted
            || (revoked_only && row.status != CredentialStatus::Revoked)
            || row
                .issuer_valid_until
                .is_some_and(|expiry| expiry <= row.received_at)
            || expiry_window.is_some_and(|window| {
                row.issuer_valid_until
                    .is_none_or(|expiry| !window.contains(expiry))
            })
            || &row.holder != query.holder
            || query.format.is_some_and(|format| row.format != format)
            || previous.is_some_and(|last| last >= &row.id)
        {
            return Err(failure(Reason::ProviderInvalidResponse));
        }
        previous = Some(&row.id);
    }
    Ok(())
}
