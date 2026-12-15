// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use std::{fs, io::Write, path::PathBuf};

use reallyme_wallet_lifecycle::{
    restore_wallet_lifecycle, WalletLifecycleEvent, WalletLifecycleEvidenceKind,
    WalletLifecycleEvidenceRecord, WalletLifecycleRecord, WalletLifecycleState,
};
use reallyme_wallet_proto_codec::wallet_consent_grant::encode_wallet_consent_grant_record;
use reallyme_wallet_storage::WalletConsentGrantStoragePage;

use super::{
    id, pb, time, Access, NonEmptyIdentifier, Reason, UnixTimestamp,
    WalletConsentGrantAuthorization, WalletConsentGrantResult, WalletConsentGrantStore,
    WalletConsentGrantTransaction, Zeroizing, NOW, WALLET,
};

#[derive(Clone)]
struct Cursor {
    wallet: NonEmptyIdentifier,
    holder: [u8; 32],
    authority: [u8; 32],
    generation: u64,
    page_size: u32,
    after: pb::WalletConsentGrantRecord,
}

pub(super) struct Store {
    pub(super) lifecycle: WalletLifecycleRecord,
    pub(super) selected: NonEmptyIdentifier,
    pub(super) holder: [u8; 32],
    pub(super) scope: [u8; 32],
    pub(super) now: i64,
    pub(super) first_write_time: i64,
    pub(super) approved: Option<pb::CreateWalletConsentGrantRequest>,
    pub(super) may_authorize: bool,
    pub(super) may_release: bool,
    pub(super) may_use: bool,
    pub(super) bypass_row_filter: bool,
    pub(super) lost_response: bool,
    pub(super) writes: u64,
    pub(super) reads: usize,
    pub(super) rows: Vec<pb::WalletConsentGrantRecord>,
    pub(super) disk: Option<PathBuf>,
    cursor: Option<Cursor>,
}

impl Store {
    pub(super) fn new() -> Self {
        Self {
            lifecycle: lifecycle(WALLET, WalletLifecycleState::Active),
            selected: id(WALLET),
            holder: [4; 32],
            scope: [5; 32],
            now: NOW,
            first_write_time: NOW,
            approved: None,
            may_authorize: true,
            may_release: true,
            may_use: true,
            bypass_row_filter: false,
            lost_response: false,
            writes: 0,
            reads: 0,
            rows: Vec::new(),
            disk: None,
            cursor: None,
        }
    }

    fn persist(&self) -> WalletConsentGrantResult<()> {
        let Some(path) = self.disk.as_ref() else {
            return Ok(());
        };
        let [record] = self.rows.as_slice() else {
            return Err(Reason::Unavailable.into());
        };
        let parent = path.parent().ok_or(Reason::Unavailable)?;
        let temporary = parent.join("pending.pb");
        let bytes = encode_wallet_consent_grant_record(record).map_err(|_| Reason::Unavailable)?;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .map_err(|_| Reason::Unavailable)?;
        file.write_all(&bytes).map_err(|_| Reason::Unavailable)?;
        file.sync_all().map_err(|_| Reason::Unavailable)?;
        fs::rename(temporary, path).map_err(|_| Reason::Unavailable)?;
        fs::File::open(parent)
            .and_then(|file| file.sync_all())
            .map_err(|_| Reason::Unavailable)?;
        Ok(())
    }
}

impl WalletConsentGrantStore for Store {
    fn transact_consent_grants<T>(
        &mut self,
        _: &NonEmptyIdentifier,
        operation: impl FnOnce(&mut dyn WalletConsentGrantTransaction) -> WalletConsentGrantResult<T>,
    ) -> WalletConsentGrantResult<T> {
        let previous = self.rows.clone();
        let result = operation(self);
        if !self.may_release {
            self.rows = previous;
            return Err(Reason::Denied.into());
        }
        if result.is_err() {
            self.rows = previous;
            return result;
        }
        if self.rows != previous {
            self.persist()?;
            self.writes = self.writes.checked_add(1).ok_or(Reason::Unavailable)?;
            if self.lost_response {
                self.lost_response = false;
                return Err(Reason::Unavailable.into());
            }
        }
        result
    }
}

impl WalletConsentGrantTransaction for Store {
    fn wallet_lifecycle(&mut self) -> WalletConsentGrantResult<WalletLifecycleRecord> {
        Ok(self.lifecycle.clone())
    }

    fn authorize(
        &mut self,
        access: Access<'_>,
    ) -> WalletConsentGrantResult<WalletConsentGrantAuthorization> {
        if !self.may_authorize {
            return Err(Reason::Denied.into());
        }
        if matches!(access, Access::Create(request) if self.approved.as_ref() != Some(request)) {
            return Err(Reason::Denied.into());
        }
        Ok(WalletConsentGrantAuthorization {
            wallet_instance_id: self.selected.clone(),
            holder_scope_sha256: self.holder,
            authorization_scope_sha256: self.scope,
            observed_at: time(self.now),
        })
    }

    fn read_grant(
        &mut self,
        authority: &WalletConsentGrantAuthorization,
        grant_id: &[u8],
    ) -> WalletConsentGrantResult<Option<pb::WalletConsentGrantRecord>> {
        self.reads = self.reads.checked_add(1).ok_or(Reason::Unavailable)?;
        Ok(self
            .rows
            .iter()
            .find(|row| {
                row.grant_id.as_slice() == grant_id
                    && (self.bypass_row_filter || row_is_scoped(row, authority))
            })
            .cloned())
    }

    fn insert_grant(
        &mut self,
        record: &pb::WalletConsentGrantRecord,
    ) -> WalletConsentGrantResult<()> {
        if self.rows.iter().any(|row| {
            row.wallet_instance_id == record.wallet_instance_id
                && row.holder_scope_sha256 == record.holder_scope_sha256
                && row.grant_id == record.grant_id
        }) {
            return Err(Reason::IdempotencyConflict.into());
        }
        self.rows.push(record.clone());
        Ok(())
    }

    fn replace_grant(
        &mut self,
        expected: &pb::WalletConsentGrantRecord,
        replacement: &pb::WalletConsentGrantRecord,
    ) -> WalletConsentGrantResult<()> {
        let row = self
            .rows
            .iter_mut()
            .find(|row| *row == expected)
            .ok_or(Reason::RevisionConflict)?;
        *row = replacement.clone();
        Ok(())
    }

    fn list_grants(
        &mut self,
        authority: &WalletConsentGrantAuthorization,
        request: &pb::ListWalletConsentGrantsRequest,
    ) -> WalletConsentGrantResult<WalletConsentGrantStoragePage> {
        let after = if request.cursor.is_empty() {
            None
        } else {
            let cursor = self.cursor.as_ref().ok_or(Reason::InvalidCursor)?;
            if request.cursor.as_slice() != cursor.after.grant_id.as_slice()
                || cursor.wallet != authority.wallet_instance_id
                || cursor.holder != authority.holder_scope_sha256
                || cursor.authority != authority.authorization_scope_sha256
                || cursor.generation != self.writes
                || cursor.page_size != request.page_size
            {
                return Err(Reason::InvalidCursor.into());
            }
            Some(cursor.after.grant_id.as_slice())
        };
        let mut rows: Vec<_> = self
            .rows
            .iter()
            .filter(|row| {
                (self.bypass_row_filter || row_is_scoped(row, authority))
                    && after.is_none_or(|id| row.grant_id.as_slice() > id)
            })
            .cloned()
            .collect();
        rows.sort_by(|a, b| a.grant_id.as_slice().cmp(b.grant_id.as_slice()));
        let limit = usize::try_from(request.page_size).map_err(|_| Reason::InvalidRequest)?;
        let mut next_cursor = Zeroizing::new(Vec::new());
        if rows.len() > limit {
            rows.truncate(limit);
            let after = rows.last().ok_or(Reason::Unavailable)?.clone();
            next_cursor.extend_from_slice(&after.grant_id);
            self.cursor = Some(Cursor {
                wallet: authority.wallet_instance_id.clone(),
                holder: authority.holder_scope_sha256,
                authority: authority.authorization_scope_sha256,
                generation: self.writes,
                page_size: request.page_size,
                after,
            });
        }
        Ok(WalletConsentGrantStoragePage {
            records: rows,
            next_cursor,
        })
    }

    fn recheck_grant_use(
        &mut self,
        _: &WalletConsentGrantAuthorization,
    ) -> WalletConsentGrantResult<UnixTimestamp> {
        if !self.may_use {
            return Err(Reason::Denied.into());
        }
        Ok(time(self.first_write_time))
    }
}

fn row_is_scoped(
    row: &pb::WalletConsentGrantRecord,
    authority: &WalletConsentGrantAuthorization,
) -> bool {
    row.wallet_instance_id.as_str() == authority.wallet_instance_id.as_str()
        && row.holder_scope_sha256.as_slice() == authority.holder_scope_sha256
}

pub(super) fn lifecycle(wallet: &str, state: WalletLifecycleState) -> WalletLifecycleRecord {
    let (event, kind) = if state == WalletLifecycleState::Suspended {
        (
            WalletLifecycleEvent::Suspend,
            WalletLifecycleEvidenceKind::Suspension,
        )
    } else {
        (
            WalletLifecycleEvent::CompleteProvisioning,
            WalletLifecycleEvidenceKind::Provisioning,
        )
    };
    let evidence = WalletLifecycleEvidenceRecord {
        id: id("fixture-lifecycle-evidence"),
        wallet_instance_id: id(wallet),
        event,
        kind,
        occurred_at: time(NOW),
        authority_id: id("fixture-authority"),
        evidence_ref: id("fixture-record"),
        evidence_digest: vec![1],
    };
    restore_wallet_lifecycle(
        id(wallet),
        state,
        time(NOW),
        Some(event),
        None,
        None,
        Some(evidence),
    )
    .expect("valid fixture lifecycle")
}
