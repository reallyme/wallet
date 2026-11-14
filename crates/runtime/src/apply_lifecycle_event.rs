// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Authenticate, reconcile, and atomically commit lifecycle transitions.

use crate::{
    RuntimeError, RuntimeErrorReason, RuntimeResult, WalletCoreRuntime, WalletRuntimeBackend,
};
use buffa::MessageField;
use reallyme_wallet_lifecycle::{
    apply_reconciled_wallet_lifecycle_retry, apply_wallet_lifecycle_event,
    is_wallet_lifecycle_retry, lifecycle_event_requires_verified_authority,
};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::convert::{
    wallet_lifecycle_event_from_proto, wallet_lifecycle_evidence_record_from_proto,
    wallet_lifecycle_record_to_proto,
};
use reallyme_wallet_types::{NonEmptyIdentifier, UnixTimestamp};

const MAX_EVIDENCE_AGE_SECONDS: i64 = 60;

impl<B: WalletRuntimeBackend> WalletCoreRuntime<B> {
    /// Handle the `ApplyWalletLifecycleEvent` operation variant.
    pub(crate) fn apply_wallet_lifecycle_event(
        &mut self,
        mut request: pb::ApplyWalletLifecycleEventRequest,
    ) -> RuntimeResult<pb::ApplyWalletLifecycleEventResponse> {
        let wallet_instance_id =
            NonEmptyIdentifier::new(core::mem::take(&mut request.wallet_instance_id))
                .map_err(|_| RuntimeError::new(RuntimeErrorReason::InvalidRequest))?;
        self.require_bound_wallet(&wallet_instance_id)?;
        let event = wallet_lifecycle_event_from_proto(
            request
                .event
                .as_known()
                .ok_or(RuntimeError::new(RuntimeErrorReason::InvalidRequest))?,
        )
        .map_err(RuntimeError::from)?;
        let evidence = request
            .evidence
            .as_option()
            .map(wallet_lifecycle_evidence_record_from_proto)
            .transpose()
            .map_err(RuntimeError::from)?;
        let evidence = evidence.ok_or(RuntimeError::new(RuntimeErrorReason::InvalidRequest))?;
        // A reconciliation provider may perform work before returning a
        // receipt. Reject mismatched evidence before calling it.
        if evidence.wallet_instance_id != wallet_instance_id || evidence.event != event {
            return Err(RuntimeError::new(RuntimeErrorReason::InvalidRequest));
        }
        let trusted_now = self.backend_mut().trusted_now()?;
        // Only a trusted observation can bound the age of caller-supplied evidence.
        validate_lifecycle_evidence_freshness(trusted_now, evidence.occurred_at)?;
        let (record, revision) = self
            .backend_mut()
            .get_wallet_lifecycle_record(&wallet_instance_id)?
            .into_parts();
        if record.wallet_instance_id() != &wallet_instance_id {
            return Err(RuntimeError::new(
                RuntimeErrorReason::LifecycleStoreRejected,
            ));
        }
        validate_lifecycle_predecessor_clock(
            record.updated_at(),
            trusted_now,
            evidence.occurred_at,
        )?;
        let successor = if is_wallet_lifecycle_retry(&record, event) {
            let reconciliation = self.backend_mut().reconcile_wallet_lifecycle_retry(
                &record,
                event,
                &evidence,
                trusted_now,
            )?;
            let commit_now =
                self.trusted_lifecycle_commit_time(trusted_now, evidence.occurred_at)?;
            apply_reconciled_wallet_lifecycle_retry(record, &evidence, reconciliation, commit_now)
                .map_err(|_| RuntimeError::new(RuntimeErrorReason::InvalidRequest))?
        } else {
            let successor = apply_wallet_lifecycle_event(
                record.clone(),
                event,
                evidence.occurred_at,
                Some(&evidence),
            )
            .map_err(|_| RuntimeError::new(RuntimeErrorReason::InvalidRequest))?;
            // Forged restrictive events can deny service or destroy state, so
            // authenticate them as well as events that grant access.
            if lifecycle_event_requires_verified_authority(event) {
                self.backend_mut().verify_wallet_lifecycle_authority(
                    &record,
                    event,
                    &evidence,
                    trusted_now,
                )?;
            }
            self.trusted_lifecycle_commit_time(trusted_now, evidence.occurred_at)?;
            successor
        };
        let stored_id = self
            .backend_mut()
            .compare_and_swap_wallet_lifecycle_record(revision, &successor, &evidence)?;
        if stored_id != wallet_instance_id {
            return Err(RuntimeError::new(
                RuntimeErrorReason::LifecycleStoreRejected,
            ));
        }

        Ok(pb::ApplyWalletLifecycleEventResponse {
            record: MessageField::some(wallet_lifecycle_record_to_proto(&successor)),
            ..Default::default()
        })
    }

    fn trusted_lifecycle_commit_time(
        &mut self,
        admitted_at: UnixTimestamp,
        evidence_at: UnixTimestamp,
    ) -> RuntimeResult<UnixTimestamp> {
        // Authority and reconciliation may take time, during which evidence can
        // expire or the trusted clock can move backward. Recheck before storage.
        let observed_at = self.backend_mut().trusted_now()?;
        validate_lifecycle_commit_clock(admitted_at, observed_at, evidence_at)?;
        Ok(observed_at)
    }
}

fn validate_lifecycle_predecessor_clock(
    predecessor_at: UnixTimestamp,
    observed_at: UnixTimestamp,
    evidence_at: UnixTimestamp,
) -> RuntimeResult<()> {
    require_nondecreasing_clock(predecessor_at, observed_at)?;
    // Reconciliation can perform work before the domain transition runs.
    // Check its evidence watermark before invoking the provider.
    if evidence_at < predecessor_at {
        return Err(RuntimeError::new(RuntimeErrorReason::InvalidRequest));
    }
    Ok(())
}

fn validate_lifecycle_commit_clock(
    admitted_at: UnixTimestamp,
    observed_at: UnixTimestamp,
    evidence_at: UnixTimestamp,
) -> RuntimeResult<()> {
    require_nondecreasing_clock(admitted_at, observed_at)?;
    validate_lifecycle_evidence_freshness(observed_at, evidence_at)
}

fn require_nondecreasing_clock(
    previous: UnixTimestamp,
    observed: UnixTimestamp,
) -> RuntimeResult<()> {
    if observed < previous {
        return Err(lifecycle_clock_skew());
    }
    Ok(())
}

fn validate_lifecycle_evidence_freshness(
    observed_at: UnixTimestamp,
    evidence_at: UnixTimestamp,
) -> RuntimeResult<()> {
    let age = observed_at
        .as_seconds()
        .checked_sub(evidence_at.as_seconds())
        .ok_or_else(lifecycle_clock_skew)?;
    if !(0..=MAX_EVIDENCE_AGE_SECONDS).contains(&age) {
        return Err(lifecycle_clock_skew());
    }
    Ok(())
}

fn lifecycle_clock_skew() -> RuntimeError {
    RuntimeError::new(RuntimeErrorReason::LifecycleClockSkew)
}

#[cfg(kani)]
#[path = "lifecycle_clock_proof_tests.rs"]
mod proofs;
