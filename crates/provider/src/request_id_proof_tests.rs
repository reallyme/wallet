// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{ProviderContractErrorReason, ProviderExecutorId, ProviderRequestSequence};

#[kani::proof]
fn provider_request_ids_never_wrap_or_reopen() {
    let raw_executor: u64 = kani::any();
    let Ok(executor_id) = ProviderExecutorId::new(raw_executor) else {
        assert_eq!(raw_executor, 0);
        return;
    };
    assert_ne!(raw_executor, 0);
    assert_eq!(executor_id.value(), raw_executor);
    assert_eq!(ProviderRequestSequence::new(executor_id).next_request_id, 1);

    let current: u64 = kani::any();
    let mut sequence = ProviderRequestSequence {
        executor_id,
        next_request_id: current,
    };
    let first = sequence.take_next().map_err(|error| error.reason);
    if current == 0 {
        assert_eq!(first, Err(ProviderContractErrorReason::RequestIdExhausted));
        assert_eq!(sequence.next_request_id, 0);
    } else {
        assert_eq!(first, Ok(current));
        assert_eq!(
            sequence.next_request_id,
            current.checked_add(1).unwrap_or(0)
        );
    }
    if current == 0 || current == u64::MAX {
        assert_eq!(
            sequence.take_next().map_err(|error| error.reason),
            Err(ProviderContractErrorReason::RequestIdExhausted)
        );
        assert_eq!(sequence.next_request_id, 0);
    }
    kani::cover!(current == 0);
    kani::cover!(current == u64::MAX && first == Ok(u64::MAX));
}
