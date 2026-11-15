// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{require_correlated_exchange, ProviderExchangeHeader};
use crate::{ProviderContractErrorReason, WALLET_PROVIDER_CONTRACT_VERSION};

#[kani::proof]
fn provider_exchange_requires_current_version_executor_and_request() {
    let (request_version, response_version): (u32, u32) = kani::any();
    let (request_executor, response_executor): (u64, u64) = kani::any();
    let (request_id, response_id): (u64, u64) = kani::any();
    let actual = require_correlated_exchange(
        ProviderExchangeHeader {
            version: request_version,
            executor_id: request_executor,
            request_id,
        },
        ProviderExchangeHeader {
            version: response_version,
            executor_id: response_executor,
            request_id: response_id,
        },
    );

    let versions_match = request_version == WALLET_PROVIDER_CONTRACT_VERSION
        && response_version == WALLET_PROVIDER_CONTRACT_VERSION;
    let executors_match = request_executor != 0 && request_executor == response_executor;
    let requests_match = request_id != 0 && request_id == response_id;
    let expected = if !versions_match {
        Some(ProviderContractErrorReason::ResponseVersionMismatch)
    } else if !executors_match {
        Some(ProviderContractErrorReason::ResponseExecutorMismatch)
    } else if !requests_match {
        Some(ProviderContractErrorReason::ResponseRequestMismatch)
    } else {
        None
    };
    assert_eq!(actual.err().map(|error| error.reason), expected);
    kani::cover!(versions_match && executors_match && requests_match);
    kani::cover!(versions_match && executors_match && request_id != 0 && request_id != response_id);
    kani::cover!(versions_match && !executors_match && requests_match);
    kani::cover!(!versions_match && executors_match && requests_match);
}
