// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Check the time bounds when issuing and consuming a reconciliation receipt.

use reallyme_wallet_types::{UnixTimestamp, MAX_SAFE_UNIX_TIMESTAMP_SECONDS};

use super::{validate_retry_commit_times, validate_retry_issue_times};
use crate::LifecycleErrorReason;

fn timestamp() -> UnixTimestamp {
    let seconds = kani::any_where(|&value| (0..=MAX_SAFE_UNIX_TIMESTAMP_SECONDS).contains(&value));
    UnixTimestamp::from_seconds(seconds).expect("symbolic seconds are in the timestamp domain")
}

#[kani::proof]
fn retry_issuance_requires_fresh_evidence_at_or_after_failure() {
    let (failure, evidence, reconciled) = (timestamp(), timestamp(), timestamp());
    let latest = evidence.as_seconds() + 60;
    let result = validate_retry_issue_times(failure, evidence, reconciled);
    let eligible =
        failure <= evidence && evidence <= reconciled && reconciled.as_seconds() <= latest;
    let expected = if eligible {
        Ok(())
    } else {
        Err(LifecycleErrorReason::InvalidEvidence)
    };
    assert_eq!(result.map_err(|error| error.reason), expected);
    kani::cover!(failure == evidence && reconciled.as_seconds() == latest && result.is_ok());
    kani::cover!(failure <= evidence && reconciled.as_seconds() == latest + 1 && result.is_err());
    kani::cover!(reconciled == evidence && evidence < failure && result.is_err());
    kani::cover!(failure <= evidence && reconciled < evidence && result.is_err());
}

#[kani::proof]
fn retry_commit_requires_fresh_evidence_and_reconciliation() {
    let (evidence, reconciled, now) = (timestamp(), timestamp(), timestamp());
    let earliest = evidence.max(reconciled);
    let latest = evidence.min(reconciled).as_seconds() + 60;
    let result = validate_retry_commit_times(evidence, reconciled, now);
    let eligible = earliest <= now && now.as_seconds() <= latest;
    let expected = if eligible {
        Ok(())
    } else {
        Err(LifecycleErrorReason::InvalidEvidence)
    };
    assert_eq!(result.map_err(|error| error.reason), expected);
    kani::cover!(evidence < reconciled && now.as_seconds() == latest && result.is_ok());
    kani::cover!(
        evidence < reconciled
            && now.as_seconds() == latest + 1
            && now == reconciled
            && result.is_err()
    );
    kani::cover!(evidence == now && now < reconciled && result.is_err());
    kani::cover!(reconciled == now && now < evidence && result.is_err());
}
