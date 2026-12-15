// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use crypto_core::{CryptoError, RngOutputKind};
use crypto_csprng::SecureRandom;
use reallyme_wallet_proto_codec::convert::unix_timestamp_to_proto;
use reallyme_wallet_types::{KeyHandleId, NonEmptyIdentifier};

use crate::wallet_open_provider::{
    acquire_wallet_open, redeem_wallet_open, VerifiedWalletOpenHolder, WalletOpenInstallation,
    WalletOpenProviderStore, WalletOpenProviderTransaction,
};
use crate::{
    ProviderExecutorId, WalletOpenSessionError, WalletOpenSessionErrorReason as OpenReason,
};

use super::super::{
    failure, initial_redeemed_wallet_session_record, pb, Reason, RecordRevision, UnixTimestamp,
    VerifiedWalletUnlockHolder, WalletLifecycleState, WalletSessionResult, WalletSessionStore,
    WalletSessionTransaction, Zeroizing,
};

pub(super) const WALLET: &str = "fixture-instance";
pub(super) const HOLDER: &str = "fixture-holder";
pub(super) const OPEN_PROOF: &[u8] = b"authorized open fixture";
pub(super) const UNLOCK_PROOF: &[u8] = b"authorized unlock fixture";
pub(super) const START: i64 = 1_800_000_500;
pub(super) const OPEN_EXPIRY: i64 = START + 40;
const LIFECYCLE: u64 = 6;
const INSTALLATION: [u8; 32] = [9; 32];

type OpenResult<T> = Result<T, WalletOpenSessionError>;

pub(super) fn time(seconds: i64) -> UnixTimestamp {
    UnixTimestamp::from_seconds(seconds).expect("valid fixture time")
}

pub(super) fn revision(value: u64) -> pb::RecordRevision {
    pb::RecordRevision { value }
}

pub(super) struct Random(pub(super) u8);

impl SecureRandom for Random {
    fn fill_secure(&mut self, output: &mut [u8], _: RngOutputKind) -> Result<(), CryptoError> {
        output.fill(self.0);
        self.0 = self
            .0
            .checked_add(1)
            .ok_or(CryptoError::PROVIDER_RANDOMNESS_UNAVAILABLE)?;
        Ok(())
    }
}

struct Reservation {
    executor: ProviderExecutorId,
    binding: pb::WalletOpenSessionBinding,
    capability: Zeroizing<[u8; 32]>,
}

pub(super) struct UnlockApproval {
    pub(super) locked: pb::WalletManagedSessionRecord,
    pub(super) holder: &'static str,
    pub(super) verified_at: i64,
    pub(super) expires_at: i64,
}

pub(super) struct Store {
    reservation: Option<Reservation>,
    pub(super) records: Vec<pb::WalletManagedSessionRecord>,
    staged: Option<pb::WalletManagedSessionRecord>,
    pub(super) now: i64,
    pub(super) lifecycle: WalletLifecycleState,
    pub(super) lifecycle_revision: u64,
    pub(super) installation: [u8; 32],
    pub(super) current_holder: &'static str,
    pub(super) approved: Option<UnlockApproval>,
    pub(super) deny_after_unlock_authentication: bool,
    pub(super) deny_release: bool,
    pub(super) lose_delivery: bool,
    pub(super) bypass_lookup: bool,
    pub(super) reads: usize,
    pub(super) writes: usize,
    pub(super) unlock_checks: usize,
    #[cfg(unix)]
    pub(super) disk: Option<std::path::PathBuf>,
}

impl Store {
    pub(super) fn new() -> Self {
        Self {
            reservation: None,
            records: Vec::new(),
            staged: None,
            now: START,
            lifecycle: WalletLifecycleState::Active,
            lifecycle_revision: LIFECYCLE,
            installation: INSTALLATION,
            current_holder: HOLDER,
            approved: None,
            deny_after_unlock_authentication: false,
            deny_release: false,
            lose_delivery: false,
            bypass_lookup: false,
            reads: 0,
            writes: 0,
            unlock_checks: 0,
            #[cfg(unix)]
            disk: None,
        }
    }

    pub(super) fn reserve(
        &mut self,
        attempt: u8,
        random: &mut Random,
    ) -> pb::RedeemWalletOpenSessionProviderRequest {
        let now = unix_timestamp_to_proto(time(self.now));
        let lifecycle_revision = revision(self.lifecycle_revision);
        let grant = acquire_wallet_open(
            self,
            random,
            &wallet(),
            executor(),
            &pb::AcquireWalletOpenSessionProviderRequest::default()
                .with_wallet_instance_id(WALLET)
                .with_lifecycle_revision(lifecycle_revision)
                .with_observed_at(now.clone())
                .with_open(
                    pb::OpenWalletSessionRequest::default()
                        .with_attempt_id(vec![attempt; 32])
                        .with_holder_authorization(OPEN_PROOF.to_vec()),
                ),
        )
        .expect("acquire the exact fixture grant");
        pb::RedeemWalletOpenSessionProviderRequest::default()
            .with_binding(grant.binding.as_option().expect("granted binding").clone())
            .with_observed_at(now)
            .with_capability(grant.capability.as_slice().to_vec())
    }

    pub(super) fn redeem(
        &mut self,
        request: &pb::RedeemWalletOpenSessionProviderRequest,
    ) -> OpenResult<pb::WalletOpenSessionBinding> {
        let mut redeemed = redeem_wallet_open(self, &wallet(), executor(), request)?;
        redeemed
            .binding
            .take()
            .ok_or(open_failure(OpenReason::Unavailable))
    }

    pub(super) fn open(
        &mut self,
        attempt: u8,
        random: &mut Random,
    ) -> pb::WalletOpenSessionBinding {
        let request = self.reserve(attempt, random);
        self.redeem(&request)
            .expect("durably redeem the exact fixture grant")
    }

    pub(super) fn approve_unlock(&mut self, binding: &pb::WalletOpenSessionBinding) {
        let locked = self
            .records
            .iter()
            .find(|record| record.binding.as_option() == Some(binding))
            .expect("fixture redeemed binding");
        self.approved = Some(UnlockApproval {
            locked: locked.clone(),
            holder: HOLDER,
            verified_at: self.now,
            expires_at: self.now + 20,
        });
    }

    fn installation(&self) -> WalletOpenInstallation {
        WalletOpenInstallation {
            lifecycle_revision: RecordRevision::new(self.lifecycle_revision),
            lifecycle_state: self.lifecycle,
            generation: Zeroizing::new(self.installation),
            now: time(self.now),
        }
    }

    fn persist(&self, record: &pb::WalletManagedSessionRecord) -> WalletSessionResult<()> {
        #[cfg(unix)]
        if let Some(path) = self.disk.as_ref() {
            use reallyme_wallet_proto_codec::wallet_session::encode_wallet_managed_session_record;
            use std::{fs, io::Write};

            let unavailable = || failure(Reason::Unavailable);
            let parent = path.parent().ok_or_else(unavailable)?;
            let wire = encode_wallet_managed_session_record(record).map_err(|_| unavailable())?;
            let mut staging = tempfile::NamedTempFile::new_in(parent).map_err(|_| unavailable())?;
            staging.write_all(&wire).map_err(|_| unavailable())?;
            staging.as_file().sync_all().map_err(|_| unavailable())?;
            staging.persist(path).map_err(|_| unavailable())?;
            fs::File::open(parent)
                .and_then(|directory| directory.sync_all())
                .map_err(|_| unavailable())?;
        }
        let _ = record;
        Ok(())
    }
}

impl WalletOpenProviderStore for Store {
    fn transact_open<T>(
        &mut self,
        operation: impl FnOnce(&mut dyn WalletOpenProviderTransaction) -> OpenResult<T>,
    ) -> OpenResult<T> {
        operation(self)
    }
}

impl WalletOpenProviderTransaction for Store {
    fn authenticate_open_holder(
        &mut self,
        wallet: &NonEmptyIdentifier,
        _: &[u8; 32],
        proof: &[u8],
    ) -> OpenResult<VerifiedWalletOpenHolder> {
        if wallet.as_str() != WALLET || proof != OPEN_PROOF || self.current_holder != HOLDER {
            return Err(open_failure(OpenReason::Denied));
        }
        Ok(VerifiedWalletOpenHolder {
            holder: KeyHandleId::try_from(HOLDER).expect("fixture key"),
            authenticated_at: time(START),
            expires_at: time(OPEN_EXPIRY),
        })
    }

    fn observe_open_installation(
        &mut self,
        wallet: &NonEmptyIdentifier,
        holder: &KeyHandleId,
    ) -> OpenResult<WalletOpenInstallation> {
        if wallet.as_str() != WALLET || holder.as_str() != self.current_holder {
            return Err(open_failure(OpenReason::Denied));
        }
        Ok(self.installation())
    }

    fn claim_open_attempt(
        &mut self,
        executor: ProviderExecutorId,
        binding: &pb::WalletOpenSessionBinding,
        capability: &[u8; 32],
    ) -> OpenResult<()> {
        if self.reservation.is_some()
            || self.records.iter().any(|record| {
                record
                    .binding
                    .as_option()
                    .is_some_and(|found| found.attempt_id == binding.attempt_id)
            })
        {
            return Err(open_failure(OpenReason::Replay));
        }
        self.reservation = Some(Reservation {
            executor,
            binding: binding.clone(),
            capability: Zeroizing::new(*capability),
        });
        Ok(())
    }

    fn consume_open_grant(
        &mut self,
        executor: ProviderExecutorId,
        binding: &pb::WalletOpenSessionBinding,
        capability: &[u8; 32],
    ) -> OpenResult<()> {
        if self
            .records
            .iter()
            .any(|record| record.binding.as_option() == Some(binding))
        {
            return Err(open_failure(OpenReason::Replay));
        }
        let reserved = self
            .reservation
            .as_ref()
            .ok_or(open_failure(OpenReason::Denied))?;
        if reserved.executor != executor
            || &reserved.binding != binding
            || &*reserved.capability != capability
        {
            return Err(open_failure(OpenReason::Denied));
        }
        let record = initial_redeemed_wallet_session_record(binding, time(self.now))
            .map_err(|_| open_failure(OpenReason::Unavailable))?;
        self.persist(&record)
            .map_err(|_| open_failure(OpenReason::Unavailable))?;
        self.records.push(record);
        self.reservation = None;
        Ok(())
    }
}

impl WalletSessionStore for Store {
    fn transact_wallet_session<T>(
        &mut self,
        _: &pb::WalletOpenSessionBinding,
        operation: impl FnOnce(&mut dyn WalletSessionTransaction) -> WalletSessionResult<T>,
    ) -> WalletSessionResult<T> {
        let result = operation(self);
        let staged = self.staged.take();
        let result = result?;
        if self.deny_release {
            return Err(failure(Reason::Denied));
        }
        if let Some(staged) = staged {
            let index = self
                .records
                .iter()
                .position(|row| row.binding == staged.binding)
                .ok_or(failure(Reason::Denied))?;
            self.persist(&staged)?;
            self.records[index] = staged;
            self.writes += 1;
            if self.lose_delivery {
                self.lose_delivery = false;
                return Err(failure(Reason::Unavailable));
            }
        }
        Ok(result)
    }
}

impl WalletSessionTransaction for Store {
    fn observe_installation(
        &mut self,
        binding: &pb::WalletOpenSessionBinding,
    ) -> WalletSessionResult<WalletOpenInstallation> {
        if self.current_holder != binding.holder_key_handle_id.as_str()
            || binding.wallet_instance_id.as_str() != WALLET
        {
            return Err(failure(Reason::Denied));
        }
        Ok(self.installation())
    }

    fn read_redeemed_session(
        &mut self,
        binding: &pb::WalletOpenSessionBinding,
    ) -> WalletSessionResult<Option<pb::WalletManagedSessionRecord>> {
        self.reads += 1;
        Ok(self
            .records
            .iter()
            .find(|row| self.bypass_lookup || row.binding.as_option() == Some(binding))
            .cloned())
    }

    fn authenticate_unlock_holder(
        &mut self,
        locked: &pb::WalletManagedSessionRecord,
        proof: &[u8],
    ) -> WalletSessionResult<VerifiedWalletUnlockHolder> {
        self.unlock_checks += 1;
        let approval = self.approved.as_ref().ok_or(failure(Reason::Denied))?;
        if &approval.locked != locked || proof != UNLOCK_PROOF {
            return Err(failure(Reason::Denied));
        }
        let verified = VerifiedWalletUnlockHolder {
            holder: KeyHandleId::try_from(approval.holder).expect("fixture key"),
            authenticated_at: time(approval.verified_at),
            expires_at: time(approval.expires_at),
        };
        if self.deny_after_unlock_authentication {
            self.current_holder = "superseded-fixture-holder";
        }
        Ok(verified)
    }

    fn replace_session(
        &mut self,
        expected: &pb::WalletManagedSessionRecord,
        replacement: &pb::WalletManagedSessionRecord,
    ) -> WalletSessionResult<()> {
        if !self.records.contains(expected) || replacement.binding != expected.binding {
            return Err(failure(Reason::StaleRevision));
        }
        self.staged = Some(replacement.clone());
        Ok(())
    }
}

fn wallet() -> NonEmptyIdentifier {
    NonEmptyIdentifier::try_from(WALLET).expect("fixture instance")
}

fn executor() -> ProviderExecutorId {
    ProviderExecutorId::new(5).expect("fixture executor")
}

const fn open_failure(reason: OpenReason) -> WalletOpenSessionError {
    WalletOpenSessionError { reason }
}
