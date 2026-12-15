// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Execute a standalone Wallet inventory list request under current authority.

use crypto_csprng::SecureRandom;
use reallyme_wallet_lifecycle::WalletOperation;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::{
    credential_inventory_list::{
        decode_list_credential_summaries_request, encode_list_credential_summaries_response,
    },
    ProtoResult,
};
use reallyme_wallet_storage::{
    CredentialInventoryPageStore, CredentialInventoryStorageProfile, StorageErrorReason,
};
use reallyme_wallet_types::{KeyHandleId, NonEmptyIdentifier, UnixTimestamp};
use thiserror::Error;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::prepare_inventory_list::CredentialInventoryListPlan;
use crate::{
    CredentialInventoryCursorKey, RuntimeErrorReason, WalletCoreRuntime, WalletRuntimeBackend,
};

type Reason = CredentialInventoryListErrorReason;
pub(crate) type ListResult<T> = Result<T, CredentialInventoryListError>;

/// Stable Wallet list failure with no inventory or backend identifiers.
#[derive(Debug, Error)]
#[error("credential inventory list failed: {reason}")]
pub struct CredentialInventoryListError {
    /// Reason suitable for a typed wire outcome.
    pub reason: CredentialInventoryListErrorReason,
}

/// Reasons for refusing a credential inventory query.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum CredentialInventoryListErrorReason {
    /// Current Wallet Unit or holder authority does not permit this query.
    #[error("authorization_denied")]
    AuthorizationDenied,
    /// The current authority deadline has been reached.
    #[error("authorization_expired")]
    AuthorizationExpired,
    /// The continuation is malformed or does not authenticate for this query.
    #[error("invalid_cursor")]
    InvalidCursor,
    /// The continuation's original deadline has been reached.
    #[error("cursor_expired")]
    CursorExpired,
    /// The page's inventory generation is no longer current.
    #[error("inventory_changed")]
    InventoryChanged,
    /// Current time, authority or inventory storage could not be obtained.
    #[error("provider_unavailable")]
    ProviderUnavailable,
    /// The inventory provider violated its output contract.
    #[error("provider_invalid_response")]
    ProviderInvalidResponse,
    /// The provider cannot apply the requested selector during its read.
    #[error("selector_unsupported")]
    SelectorUnsupported,
}

pub(crate) const fn failure(reason: Reason) -> CredentialInventoryListError {
    CredentialInventoryListError { reason }
}

impl From<Reason> for pb::CredentialInventoryListErrorReason {
    fn from(reason: Reason) -> Self {
        match reason {
            Reason::AuthorizationDenied => Self::AuthorizationDenied,
            Reason::AuthorizationExpired => Self::AuthorizationExpired,
            Reason::InvalidCursor => Self::InvalidCursor,
            Reason::CursorExpired => Self::CursorExpired,
            Reason::InventoryChanged => Self::InventoryChanged,
            Reason::ProviderUnavailable => Self::ProviderUnavailable,
            Reason::ProviderInvalidResponse => Self::ProviderInvalidResponse,
            Reason::SelectorUnsupported => Self::SelectorUnsupported,
        }
    }
}

/// Current host-authenticated authority to enumerate one holder's credentials.
#[derive(ZeroizeOnDrop)]
pub struct CredentialInventoryAuthorization {
    pub(crate) holder: KeyHandleId,
    pub(crate) scope: [u8; 32],
    pub(crate) valid_until: UnixTimestamp,
}

impl CredentialInventoryAuthorization {
    /// Bind a receipt to the authenticated holder and exclusive deadline.
    /// The opaque scope must identify the authenticated principal and its
    /// grant generation. Change it on principal change, revocation and regrant,
    /// or a change of effective grant, even when the holder remains the same.
    pub fn new(
        holder: KeyHandleId,
        scope: Zeroizing<[u8; 32]>,
        valid_until: UnixTimestamp,
    ) -> Result<Self, CredentialInventoryListError> {
        if scope.iter().all(|byte| *byte == 0) {
            return Err(failure(Reason::ProviderInvalidResponse));
        }
        Ok(Self {
            holder,
            scope: *scope,
            valid_until,
        })
    }

    pub(crate) fn require_current(&self, now: UnixTimestamp) -> ListResult<()> {
        if now >= self.valid_until {
            return Err(failure(Reason::AuthorizationExpired));
        }
        Ok(())
    }
}

/// Host composition for the optional standalone inventory list capability.
pub trait CredentialInventoryListProvider {
    /// Authenticate the current principal's live list grant for this Wallet Unit.
    /// Resolve the bound holder from host authority. Re-reads must reflect
    /// withdrawal, reassignment and expiry, including while storage is reading.
    /// The runtime never passes a caller-supplied holder or authority receipt.
    fn authorize_inventory_list(
        &mut self,
        wallet: &NonEmptyIdentifier,
        now: UnixTimestamp,
    ) -> Result<CredentialInventoryAuthorization, CredentialInventoryListError>;

    /// Access the authenticated full-record inventory selected for this handle.
    fn inventory(&mut self) -> &mut dyn CredentialInventoryPageStore;

    /// Supply the configured cryptographically secure nonce source for cursors.
    fn cursor_random(&mut self) -> &mut dyn SecureRandom;
}

impl<B: WalletRuntimeBackend> WalletCoreRuntime<B> {
    /// Execute a standalone v1 inventory page request. Identity supplies a
    /// provider tied to the same authenticated Wallet handle and an
    /// installation-local cursor key. The request never enters the mutation
    /// journal. Failure never returns a partial page or a new continuation.
    pub fn execute_list_credential_summaries_v1(
        &mut self,
        bytes: &[u8],
        provider: &mut (impl CredentialInventoryListProvider + ?Sized),
        key: &CredentialInventoryCursorKey,
    ) -> ProtoResult<Zeroizing<Vec<u8>>> {
        let request = decode_list_credential_summaries_request(bytes)?;
        encode_inventory_list_outcome(self.list_credential_summaries(provider, key, &request))
    }

    fn list_credential_summaries(
        &mut self,
        provider: &mut (impl CredentialInventoryListProvider + ?Sized),
        key: &CredentialInventoryCursorKey,
        request: &pb::ListCredentialSummariesRequest,
    ) -> ListResult<pb::CredentialInventoryPage> {
        let wallet = self
            .backend()
            .bound_wallet_instance_id()
            .ok_or_else(|| failure(Reason::AuthorizationDenied))?;
        let started = self.authorize_inventory_lifecycle(&wallet)?;
        let authorization = provider.authorize_inventory_list(&wallet, started)?;
        let now = self.inventory_now()?;
        if now < started {
            return Err(failure(Reason::ProviderUnavailable));
        }
        let plan =
            CredentialInventoryListPlan::new(wallet.clone(), authorization, request, now, key)?;
        let query = plan.query();
        let continuation = query.after.is_some();
        let store = provider.inventory();
        if store.bound_wallet_instance_id() != &wallet {
            return Err(failure(Reason::AuthorizationDenied));
        }
        if store.storage_profile() != CredentialInventoryStorageProfile::FullRecordLocalV1 {
            return Err(failure(Reason::ProviderUnavailable));
        }
        let revoked_only = plan.local_status().is_some();
        let page = if let Some(window) = plan.expiry_window() {
            store.read_credential_inventory_page_in_expiry_window(&query, window, revoked_only)
        } else if revoked_only {
            store.read_revoked_credential_inventory_page(&query)
        } else {
            store.read_credential_inventory_page(&query)
        }
        .map_err(|error| match error.reason {
            StorageErrorReason::RevisionConflict if continuation => {
                failure(Reason::InventoryChanged)
            }
            StorageErrorReason::UnsupportedQuery => failure(Reason::SelectorUnsupported),
            _ => failure(Reason::ProviderUnavailable),
        })?;
        let pending = plan.hold_page(page, || provider.cursor_random())?;
        // Storage and entropy may block. Refresh authority before releasing the page.
        let observed = self.inventory_now()?;
        pending.require_preliminary_authority(observed)?;
        let current = provider.authorize_inventory_list(&wallet, observed)?;
        let completed = self.authorize_inventory_lifecycle(&wallet)?;
        pending.finish(current, observed, completed, key)
    }

    fn authorize_inventory_lifecycle(
        &mut self,
        wallet: &NonEmptyIdentifier,
    ) -> ListResult<UnixTimestamp> {
        let backend = self.backend_mut();
        if backend.bound_wallet_instance_id().as_ref() != Some(wallet) {
            return Err(failure(Reason::AuthorizationDenied));
        }
        backend
            .authorize_wallet_operation(WalletOperation::ReadWalletRecords)
            .map_err(|error| {
                if error.reason == RuntimeErrorReason::LifecyclePolicyDenied {
                    failure(Reason::AuthorizationDenied)
                } else {
                    failure(Reason::ProviderUnavailable)
                }
            })?;
        self.inventory_now()
    }

    fn inventory_now(&mut self) -> ListResult<UnixTimestamp> {
        self.backend_mut()
            .trusted_now()
            .map_err(|_| failure(Reason::ProviderUnavailable))
    }
}

/// Encode the common standalone response for native and resumable listing.
pub fn encode_inventory_list_outcome(
    result: Result<pb::CredentialInventoryPage, CredentialInventoryListError>,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    use pb::list_credential_summaries_response::Outcome;

    let outcome = match result {
        Ok(page) => Outcome::from(page),
        Err(error) => {
            Outcome::Error(pb::CredentialInventoryListErrorReason::from(error.reason).into())
        }
    };
    encode_list_credential_summaries_response(&pb::ListCredentialSummariesResponse {
        outcome: Some(outcome),
    })
}
