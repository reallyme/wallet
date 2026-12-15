// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Retained authority for a portable DID assertion key import and its replay.

use std::sync::{
    atomic::{AtomicBool, AtomicI64, Ordering},
    Arc, Weak,
};

use reallyme_wallet_proto_codec::portable_did_assertion_key::validate_portable_did_assertion_key_binding;
use reallyme_wallet_types::UnixTimestamp;

use crate::{
    PortableDidAssertionKeyImport, StorageError, StorageErrorReason, StorageResult,
    WalletImportCommitWindow,
};

/// Exact import intent and current protected grant presented to a live guard.
pub struct PortableDidAssertionKeyImportAuthorityScope<'a> {
    /// Immutable import intent and its current DID and Wallet revisions.
    pub attempt: PortableDidAssertionKeyImport<'a>,
    /// Host-derived commitment to the exact current grant and its generation.
    pub grant_scope_sha256: &'a [u8; 32],
}

/// Host authority retained from admission through commit or receipt release.
///
/// Acquire the serialization guard before taking storage-engine locks. Grant
/// revocation, delegation changes and DID or Wallet lifecycle changes must
/// serialize with the same guard. Hold it for the bounded synchronous operation
/// through response handoff. A previously verified grant alone confers no lease.
pub trait WalletPortableDidAssertionKeyImportAuthorityGuard {
    /// Authenticate the exact scope and current grant, including its own expiry,
    /// while the guard excludes concurrent authority changes.
    fn recheck_live(
        &mut self,
        scope: &PortableDidAssertionKeyImportAuthorityScope<'_>,
    ) -> StorageResult<()>;
}

/// Independent trusted clock callable at the storage engine's commit decision.
///
/// The engine can hold its writer lock when calling this clock. The clock must
/// not re-enter storage or acquire Wallet authority.
pub trait WalletPortableDidAssertionKeyImportCommitClock: Send + Sync + 'static {
    /// Return a fresh observation from the trusted clock.
    fn trusted_now(&self) -> StorageResult<UnixTimestamp>;
}

/// Live import authorization that borrows the host guard through response handoff.
///
/// The owning host can keep its guard on the calling thread. Only the time
/// check goes into a synchronous storage-engine commit veto.
pub struct PortableDidAssertionKeyImportLease<'a> {
    scope: PortableDidAssertionKeyImportAuthorityScope<'a>,
    authority: &'a mut dyn WalletPortableDidAssertionKeyImportAuthorityGuard,
    time_check: Arc<CommitTimeCheck>,
}

/// Owned time check for the synchronous storage-engine commit hook.
///
/// It depends on a live lease on the calling stack and cannot authorize effect
/// execution or receipt release on its own. Install it only for the transaction
/// that borrowed the lease, and clear it before the storage call returns.
pub struct PortableDidAssertionKeyImportCommitVeto(Weak<CommitTimeCheck>);

struct CommitTimeCheck {
    window: WalletImportCommitWindow,
    active: AtomicBool,
    last_observed_at: AtomicI64,
    clock: Arc<dyn WalletPortableDidAssertionKeyImportCommitClock>,
}

impl<'a> PortableDidAssertionKeyImportLease<'a> {
    /// Bind independently admitted authority to the exact import intent.
    ///
    /// Use the earliest deadline of the grant and any applicable evidence. A
    /// fresh lease can release the original receipt only for the same exact
    /// intent and principal scope, after a new current authorization decision.
    pub fn new(
        attempt: PortableDidAssertionKeyImport<'a>,
        grant_scope_sha256: &'a [u8; 32],
        checked_at: UnixTimestamp,
        expires_at: UnixTimestamp,
        authority: &'a mut dyn WalletPortableDidAssertionKeyImportAuthorityGuard,
        clock: Arc<dyn WalletPortableDidAssertionKeyImportCommitClock>,
    ) -> StorageResult<Self> {
        if *attempt.principal_scope_sha256 == [0; 32]
            || *grant_scope_sha256 == [0; 32]
            || attempt.did_revision.value() == 0
            || attempt.lifecycle_revision.value() == 0
            || validate_portable_did_assertion_key_binding(attempt.binding).is_err()
        {
            return Err(authorization_denied());
        }
        let window = WalletImportCommitWindow::new(checked_at, expires_at)
            .map_err(|_| authorization_expired())?;
        let mut lease = Self {
            scope: PortableDidAssertionKeyImportAuthorityScope {
                attempt,
                grant_scope_sha256,
            },
            authority,
            time_check: Arc::new(CommitTimeCheck {
                window,
                active: AtomicBool::new(true),
                last_observed_at: AtomicI64::new(checked_at.as_seconds()),
                clock,
            }),
        };
        lease.check_live()?;
        Ok(lease)
    }

    /// Borrow the exact protected scope used for storage and authority checks.
    #[must_use]
    pub const fn scope(&self) -> &PortableDidAssertionKeyImportAuthorityScope<'_> {
        &self.scope
    }

    /// Recheck current authority and trusted time under the retained guard.
    pub fn check_live(&mut self) -> StorageResult<()> {
        self.authority.recheck_live(&self.scope).inspect_err(|_| {
            self.time_check.active.store(false, Ordering::Release);
        })?;
        self.time_check.check()
    }

    /// Prepare the owned time check for the storage engine's final commit veto.
    #[must_use]
    pub fn commit_veto(&self) -> PortableDidAssertionKeyImportCommitVeto {
        PortableDidAssertionKeyImportCommitVeto(Arc::downgrade(&self.time_check))
    }

    /// Release prepared output after a final live check under the same guard.
    ///
    /// Prepare the complete response before this check and retain the guard
    /// through handoff. If a write is already durable, denial here withholds the
    /// result and leaves the original receipt for a freshly authorized retry.
    pub fn release_result<T>(&mut self, result: T) -> StorageResult<T> {
        self.check_live()?;
        Ok(result)
    }
}

impl Drop for PortableDidAssertionKeyImportLease<'_> {
    fn drop(&mut self) {
        self.time_check.active.store(false, Ordering::Release);
    }
}

impl PortableDidAssertionKeyImportCommitVeto {
    /// Check the exclusive deadline while the calling stack retains authority.
    pub fn check_at_commit(&self) -> StorageResult<()> {
        self.0.upgrade().ok_or_else(authorization_denied)?.check()
    }
}

impl CommitTimeCheck {
    fn check(&self) -> StorageResult<()> {
        if !self.active.load(Ordering::Acquire) {
            return Err(authorization_denied());
        }
        let now = self.clock.trusted_now()?;
        let seconds = now.as_seconds();
        // An older observation cannot revive a lease that the hook or the
        // response path has already seen expire.
        if seconds < self.last_observed_at.fetch_max(seconds, Ordering::AcqRel) {
            return Err(authorization_expired());
        }
        self.window
            .validate_at(now)
            .map_err(|_| authorization_expired())?;
        if !self.active.load(Ordering::Acquire) {
            return Err(authorization_denied());
        }
        Ok(())
    }
}

const fn authorization_denied() -> StorageError {
    StorageError::new(StorageErrorReason::AuthorizationDenied)
}

const fn authorization_expired() -> StorageError {
    StorageError::new(StorageErrorReason::AuthorizationExpired)
}

#[cfg(test)]
#[path = "portable_did_assertion_key_import_lease_tests.rs"]
mod tests;
