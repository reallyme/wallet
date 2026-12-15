// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Holder-scoped rights history and monotonic source receipt admission.

use pb::WalletRightsErrorReason as Reason;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::wallet_rights::{decode_journal, encode_journal, MAX_REQUESTS};
use reallyme_wallet_types::{NonEmptyIdentifier, UnixTimestamp};
use thiserror::Error;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Exact operation for the enrolled holder or the separately trusted source.
#[derive(Clone, Copy)]
pub enum WalletRightsAccess<'a> {
    /// Enumerate this holder's requests.
    List,
    /// Read only the request with this commitment.
    Status(&'a [u8]),
    /// Authenticate and admit this precise receipt against the prior request.
    Admit(&'a pb::WalletRightsReceipt),
}

/// Privacy-safe error returned by the protected journal.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("wallet rights operation failed")]
pub struct WalletRightsError {
    /// Stable Wallet error.
    pub reason: Reason,
}
impl From<Reason> for WalletRightsError {
    fn from(reason: Reason) -> Self {
        Self { reason }
    }
}

/// Result of a protected rights operation.
pub type WalletRightsResult<T> = Result<T, WalletRightsError>;

/// Current scope supplied by the installation, never by an SDK request.
#[derive(ZeroizeOnDrop)]
pub struct WalletRightsAuthority {
    /// Host-selected Wallet Unit.
    pub wallet_instance_id: NonEmptyIdentifier,
    /// Stable enrolled holder scope.
    pub holder_scope_sha256: [u8; 32],
    /// Trusted time held under the grant.
    pub observed_at: UnixTimestamp,
}

/// Installation-local journal protected by a live Wallet lifecycle and role grant.
pub trait WalletRightsStore {
    /// Hold current authorization through result release. Only release the
    /// matching status for scoped reads, even if other records share the journal.
    fn read_rights<T>(
        &mut self,
        wallet: &NonEmptyIdentifier,
        access: WalletRightsAccess<'_>,
        read: impl FnOnce(&[pb::WalletRightsReceipt]) -> WalletRightsResult<T>,
    ) -> WalletRightsResult<T>;

    /// Authenticate under a dedicated source grant, check the independent prior
    /// binding and revision, then commit the Wallet transition atomically.
    fn admit_receipt(
        &mut self,
        wallet: &NonEmptyIdentifier,
        evidence: &pb::AuthenticatedWalletRightsReceipt,
    ) -> WalletRightsResult<()>;
}

/// Validated snapshot. Storage must authenticate absence and prevent rollback.
pub struct RightsJournal(pb::WalletRightsJournal);

impl RightsJournal {
    /// Bind all stored records to the current enrollment before any lookup.
    pub fn open(
        authority: &WalletRightsAuthority,
        wire: Option<&[u8]>,
    ) -> WalletRightsResult<Self> {
        if authority.holder_scope_sha256 == [0; 32] {
            return Err(Reason::Denied.into());
        }
        let Some(wire) = wire else {
            return Ok(Self(
                pb::WalletRightsJournal::default()
                    .with_wallet_instance_id(authority.wallet_instance_id.as_str())
                    .with_holder_scope_sha256(authority.holder_scope_sha256.to_vec()),
            ));
        };
        let journal = decode_journal(wire).map_err(|_| Reason::InvalidStoredRecord)?;
        if journal.wallet_instance_id.as_str() != authority.wallet_instance_id.as_str()
            || journal.holder_scope_sha256.as_slice() != authority.holder_scope_sha256
            || journal
                .receipts
                .iter()
                .any(|receipt| receipt.recorded_at_unix > authority.observed_at.as_seconds())
        {
            return Err(Reason::InvalidStoredRecord.into());
        }
        Ok(Self(journal))
    }

    /// Do not disclose other requests under a single-request grant.
    pub fn select(
        &self,
        access: WalletRightsAccess<'_>,
    ) -> WalletRightsResult<&[pb::WalletRightsReceipt]> {
        match access {
            WalletRightsAccess::List => Ok(&self.0.receipts),
            WalletRightsAccess::Status(id) => self
                .0
                .receipts
                .iter()
                .find(|receipt| receipt.binding.request_sha256.as_slice() == id)
                .map(std::slice::from_ref)
                .ok_or(Reason::NotFound.into()),
            WalletRightsAccess::Admit(_) => Err(Reason::Denied.into()),
        }
    }

    /// Advance only the exact request authenticated by the source and the
    /// independent prior authorization. An identical retry has no side effect.
    pub fn advance(
        mut self,
        receipt: &pb::WalletRightsReceipt,
        prior: &pb::WalletRightsRequestBinding,
        current_revision: u64,
        observed_at: UnixTimestamp,
    ) -> WalletRightsResult<Option<Zeroizing<Vec<u8>>>> {
        if receipt.binding.as_option() != Some(prior)
            || prior.wallet_instance_id != self.0.wallet_instance_id
            || prior.holder_scope_sha256 != self.0.holder_scope_sha256
            || receipt.revision != current_revision
            || receipt.recorded_at_unix > observed_at.as_seconds()
        {
            return Err(Reason::Denied.into());
        }
        if let Some(previous) = self
            .0
            .receipts
            .iter_mut()
            .find(|item| item.binding.request_sha256 == prior.request_sha256)
        {
            if previous == receipt {
                return Ok(None);
            }
            if previous.binding != receipt.binding
                || previous.revision.checked_add(1) != Some(receipt.revision)
                || previous.recorded_at_unix > receipt.recorded_at_unix
            {
                return Err(Reason::RevisionConflict.into());
            }
            *previous = receipt.clone();
        } else {
            if receipt.revision != 1 {
                return Err(Reason::RevisionConflict.into());
            }
            if self.0.receipts.len() >= MAX_REQUESTS {
                return Err(Reason::CapacityExceeded.into());
            }
            self.0.receipts.push(receipt.clone());
        }
        encode_journal(&self.0)
            .map(Some)
            .map_err(|_| Reason::InvalidRequest.into())
    }
}
