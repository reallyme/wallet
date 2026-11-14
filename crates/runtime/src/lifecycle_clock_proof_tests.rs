// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Check the production trusted-time guards for lifecycle writes.

use reallyme_wallet_types::{UnixTimestamp, MAX_SAFE_UNIX_TIMESTAMP_SECONDS};

use super::{
    validate_lifecycle_commit_clock, validate_lifecycle_evidence_freshness,
    validate_lifecycle_predecessor_clock, RuntimeErrorReason,
};

fn timestamp() -> UnixTimestamp {
    let seconds = kani::any_where(|&value| (0..=MAX_SAFE_UNIX_TIMESTAMP_SECONDS).contains(&value));
    UnixTimestamp::from_seconds(seconds).expect("symbolic seconds are in the timestamp domain")
}

#[kani::proof]
fn lifecycle_admission_requires_fresh_evidence_and_a_current_clock() {
    let (stored, observed, evidence) = (timestamp(), timestamp(), timestamp());
    let latest = evidence.as_seconds() + 60;
    let result = validate_lifecycle_evidence_freshness(observed, evidence)
        .and_then(|()| validate_lifecycle_predecessor_clock(stored, observed, evidence));
    let expected = if observed < stored.max(evidence) || observed.as_seconds() > latest {
        Err(RuntimeErrorReason::LifecycleClockSkew)
    } else if evidence < stored {
        Err(RuntimeErrorReason::InvalidRequest)
    } else {
        Ok(())
    };
    assert_eq!(result.map_err(|error| error.reason), expected);
    kani::cover!(stored == observed && observed == evidence && result.is_ok());
    kani::cover!(stored <= evidence && observed.as_seconds() == latest && result.is_ok());
    kani::cover!(stored <= observed && observed.as_seconds() == latest + 1 && result.is_err());
    kani::cover!(stored <= observed && observed < evidence && result.is_err());
    kani::cover!(observed == evidence && observed < stored && result.is_err());
    kani::cover!(
        evidence < stored
            && stored == observed
            && observed.as_seconds() <= latest
            && result.is_err()
    );
}

#[kani::proof]
fn lifecycle_commit_requires_fresh_evidence_and_nondecreasing_observation() {
    let (admitted, observed, evidence) = (timestamp(), timestamp(), timestamp());
    let result = validate_lifecycle_commit_clock(admitted, observed, evidence);
    let latest = evidence.as_seconds() + 60;
    let eligible = admitted.max(evidence) <= observed && observed.as_seconds() <= latest;
    let expected = if eligible {
        Ok(())
    } else {
        Err(RuntimeErrorReason::LifecycleClockSkew)
    };
    assert_eq!(result.map_err(|error| error.reason), expected);
    kani::cover!(evidence == admitted && observed.as_seconds() == latest && result.is_ok());
    kani::cover!(evidence == admitted && observed.as_seconds() == latest + 1 && result.is_err());
    kani::cover!(
        evidence == observed
            && observed < admitted
            && admitted.as_seconds() <= latest
            && result.is_err()
    );
}
