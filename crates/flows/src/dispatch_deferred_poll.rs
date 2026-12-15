// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Transport contracts for reserved deferred issuance polls and their receipts.

use openid4vci_types::{CredentialResponse, DeferredCredentialRequest};
use reallyme_wallet_types::UnixTimestamp;
use zeroize::Zeroizing;

use super::DeferredIssuanceId;
use crate::{FlowResult, OpenId4VciAccessTokenHandle, OpenId4VciIssuanceSession};

/// Decoded issuer response and its trusted local transport receipt time.
pub struct ReceivedDeferredCredentialResponse {
    pub(crate) response: CredentialResponse,
    pub(crate) received_at: UnixTimestamp,
}

impl ReceivedDeferredCredentialResponse {
    /// Bind the response to the time at which the authenticated transport
    /// received it. Use the same trusted clock as poll admission.
    pub const fn new(response: CredentialResponse, received_at: UnixTimestamp) -> Self {
        Self {
            response,
            received_at,
        }
    }
}

/// Durable identity of one admitted send, including the exact request-body hash.
pub struct DeferredPollAttempt {
    issuance: DeferredIssuanceId,
    number: u32,
    request_sha256: Zeroizing<[u8; 32]>,
}

impl DeferredPollAttempt {
    /// Reconstruct the correlation from authenticated transport evidence.
    pub fn new(issuance: DeferredIssuanceId, number: u32, request_sha256: [u8; 32]) -> Self {
        Self {
            issuance,
            number,
            request_sha256: Zeroizing::new(request_sha256),
        }
    }

    /// Offer attempt owning this poll.
    #[must_use]
    pub const fn issuance(&self) -> &DeferredIssuanceId {
        &self.issuance
    }

    /// One-based cumulative poll number.
    #[must_use]
    pub const fn number(&self) -> u32 {
        self.number
    }

    /// Hash of the final body reserved before sending.
    #[must_use]
    pub fn request_sha256(&self) -> &[u8; 32] {
        &self.request_sha256
    }

    pub(super) fn matches(&self, other: &Self) -> bool {
        self.issuance.as_bytes() == other.issuance.as_bytes()
            && self.number == other.number
            && self.request_sha256.as_ref() == other.request_sha256.as_ref()
    }
}

/// Response authenticated by the configured transport or reconciliation adapter.
pub struct DeferredPollReceipt {
    pub(super) attempt: DeferredPollAttempt,
    pub(super) received: ReceivedDeferredCredentialResponse,
}

impl DeferredPollReceipt {
    /// Bind a validated response and its trusted local receipt time to the
    /// exact observed transport attempt. A reconciler supplies the original
    /// receipt time from that transport evidence.
    pub const fn new(
        attempt: DeferredPollAttempt,
        response: CredentialResponse,
        received_at: UnixTimestamp,
    ) -> Self {
        Self {
            attempt,
            received: ReceivedDeferredCredentialResponse::new(response, received_at),
        }
    }
}

/// Transport for one reserved deferred endpoint request.
pub trait DurableDeferredCredentialTransport {
    /// Prepare the exact body, including any request encryption. Preparation
    /// must perform no issuer I/O or reserve transport-side effects.
    fn prepare(
        &mut self,
        session: &OpenId4VciIssuanceSession,
        request: &DeferredCredentialRequest,
    ) -> FlowResult<Zeroizing<Vec<u8>>>;

    /// Send exactly the supplied body once to the session's authenticated
    /// deferred endpoint, using the bound token handle. Disable automatic retry.
    /// Authenticate and decode the response with the session's transport policy.
    fn send(
        &mut self,
        session: &OpenId4VciIssuanceSession,
        token: &OpenId4VciAccessTokenHandle,
        attempt: &DeferredPollAttempt,
        exact_body: &[u8],
    ) -> FlowResult<DeferredPollReceipt>;
}

/// Read-only recovery of an already reserved poll.
pub trait DeferredPollReconciler {
    /// Look up an authenticated correlated response for this attempt. Return
    /// `None` if the outcome is unknown. Never call the deferred endpoint again.
    fn lookup(
        &mut self,
        session: &OpenId4VciIssuanceSession,
        attempt: &DeferredPollAttempt,
    ) -> FlowResult<Option<DeferredPollReceipt>>;
}
