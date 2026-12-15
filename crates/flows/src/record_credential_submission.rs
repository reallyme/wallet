// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A proof-bearing issuance request paired with its authorized session.

use openid4vci_types::CredentialResponse;
use reallyme_wallet_consent::TrustedConsentClock;

use crate::{
    record_openid4vci_credential_request, submit_recorded_openid4vci_credential_request,
    CredentialRequestProofVerifier, DeferredIssuanceStatus, FlowError, FlowErrorReason, FlowResult,
    IssuanceState, OpenId4VciAccessTokenHandle, OpenId4VciCredentialRequester,
    OpenId4VciIssuanceSession, PreparedOpenId4VciCredentialRequest,
};

/// Trusted host dependencies for one Wallet credential request.
pub struct CredentialSubmissionProviders<'a> {
    /// Trusted Wallet time for recording and dispatch-time revalidation.
    pub clock: &'a dyn TrustedConsentClock,
    /// Proof verifier for the Wallet Unit and issuer configuration in use.
    pub proof_verifier: &'a dyn CredentialRequestProofVerifier,
    /// Issuer transport with custody of the bound token and durable reservation.
    pub requester: &'a mut dyn OpenId4VciCredentialRequester,
}

/// A recorded request borrowed from the Wallet Unit's protected issuance state.
///
/// This value keeps the proof-bearing request, session, and token handle
/// together across the record and submit steps. The token stays in its
/// transport's custody.
pub struct RecordedCredentialRequest<'a> {
    session: &'a mut OpenId4VciIssuanceSession,
    prepared: &'a PreparedOpenId4VciCredentialRequest,
    token: &'a OpenId4VciAccessTokenHandle,
    providers: CredentialSubmissionProviders<'a>,
    attempt: SubmissionAttempt,
}

#[derive(PartialEq, Eq)]
enum SubmissionAttempt {
    Recorded,
    Rejected,
    Uncertain,
}

/// The issuer result retained by the Wallet session after submission.
#[non_exhaustive]
pub enum CredentialSubmissionOutcome<'a> {
    /// The issuer returned credentials. Admission is a separate Wallet step.
    Received(&'a CredentialResponse),
    /// Polling coordinates for the original authorized issuance.
    Deferred(&'a DeferredIssuanceStatus),
}

impl<'a> RecordedCredentialRequest<'a> {
    /// Validate and record the prepared request without contacting the issuer.
    ///
    /// The Wallet host should save the protected checkpoint before submission.
    /// A rejected token or proof leaves the session unchanged.
    pub fn record(
        session: &'a mut OpenId4VciIssuanceSession,
        prepared: &'a PreparedOpenId4VciCredentialRequest,
        token: &'a OpenId4VciAccessTokenHandle,
        providers: CredentialSubmissionProviders<'a>,
    ) -> FlowResult<Self> {
        token.validate_for_session(session)?;
        let recorded = record_openid4vci_credential_request(
            session.clone(),
            prepared,
            providers.clock.now(),
            providers.proof_verifier,
        )?;
        *session = recorded;
        Ok(Self {
            session,
            prepared,
            token,
            providers,
            attempt: SubmissionAttempt::Recorded,
        })
    }

    /// Borrow the protected checkpoint for persistence or reconciliation.
    #[must_use]
    pub const fn session(&self) -> &OpenId4VciIssuanceSession {
        self.session
    }

    /// Submit the retained request using a fresh trusted clock reading.
    ///
    /// The owning flow rechecks the proof and retains its shared dispatch guard.
    /// The transport must durably reserve the exact outbound request. If
    /// delivery is uncertain, keep the recorded session for reconciliation.
    pub fn submit(&mut self) -> FlowResult<CredentialSubmissionOutcome<'_>> {
        match self.attempt {
            SubmissionAttempt::Recorded => {}
            SubmissionAttempt::Rejected => {
                return Err(FlowError::new(
                    FlowErrorReason::OpenId4VciIssuerTransportRejected,
                ));
            }
            SubmissionAttempt::Uncertain => {
                return Err(FlowError::new(
                    FlowErrorReason::CredentialSubmissionUncertain,
                ));
            }
        }
        let submitted = match submit_recorded_openid4vci_credential_request(
            self.session,
            self.token,
            self.prepared,
            self.providers.clock.now(),
            self.providers.proof_verifier,
            self.providers.requester,
        ) {
            Ok(submitted) => submitted,
            Err(error) => {
                // An authenticated issuer refusal is definitive. A second call
                // cannot turn that spent attempt into one eligible for lookup.
                self.attempt = match error.reason {
                    FlowErrorReason::OpenId4VciIssuerTransportRejected => {
                        SubmissionAttempt::Rejected
                    }
                    FlowErrorReason::CredentialSubmissionUncertain => SubmissionAttempt::Uncertain,
                    _ => SubmissionAttempt::Recorded,
                };
                return Err(error);
            }
        };
        *self.session = submitted;
        self.outcome()
    }

    /// Apply the authenticated issuer response from the transport's durable
    /// reservation for this request. This transition performs no issuer I/O.
    pub fn reconcile_authenticated_response(
        &mut self,
        response: CredentialResponse,
    ) -> FlowResult<CredentialSubmissionOutcome<'_>> {
        if self.attempt != SubmissionAttempt::Uncertain {
            return Err(FlowError::new(FlowErrorReason::InvalidTransition));
        }
        *self.session = self
            .session
            .record_reconciled_credential_response(self.prepared, response)?;
        self.attempt = SubmissionAttempt::Recorded;
        self.outcome()
    }

    fn outcome(&self) -> FlowResult<CredentialSubmissionOutcome<'_>> {
        match self.session.state() {
            IssuanceState::CredentialReceived => self
                .session
                .credential_response()
                .map(CredentialSubmissionOutcome::Received),
            IssuanceState::Deferred => self
                .session
                .deferred_issuance()
                .map(CredentialSubmissionOutcome::Deferred),
            _ => None,
        }
        .ok_or_else(|| FlowError::new(FlowErrorReason::InvalidOpenId4VciState))
    }
}
