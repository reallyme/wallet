// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{
    nonce_bound_session, nonce_request, timestamp, token_handle, AcceptRequester, LostRequester,
    NonceProofVerifier, RejectRequester, TestError,
};
use crate::{
    record_openid4vci_credential_request, submit_recorded_openid4vci_credential_request,
    CredentialRequestProofBinding, CredentialRequestProofVerifier, CredentialSubmissionOutcome,
    CredentialSubmissionProviders, FlowError, FlowErrorReason, FlowResult, IssuanceState,
    OpenId4VciAccessTokenHandle, OpenId4VciCredentialRequester, RecordedCredentialRequest,
};
use openid4vci_types::CredentialResponse;
use reallyme_openid4vci_wallet::WalletCredentialRequest;
use reallyme_wallet_consent::TrustedConsentClock;
use reallyme_wallet_types::{KeyHandleId, UnixTimestamp};
use std::cell::Cell;

struct SubmitClock(Cell<UnixTimestamp>);

impl TrustedConsentClock for SubmitClock {
    fn now(&self) -> UnixTimestamp {
        self.0.get()
    }
}

struct DeferredRequester;

impl OpenId4VciCredentialRequester for DeferredRequester {
    fn submit_credential_request(
        &mut self,
        _: &OpenId4VciAccessTokenHandle,
        _: &WalletCredentialRequest,
    ) -> FlowResult<CredentialResponse> {
        CredentialResponse::deferred("fixture-transaction".to_owned(), 5)
            .map_err(|_| FlowError::new(FlowErrorReason::OpenId4VciIssuerTransportRejected))
    }
}

#[test]
fn recorded_handoff_returns_received_or_deferred() -> Result<(), TestError> {
    let verifier = NonceProofVerifier(Some([7; 32]));
    let clock = SubmitClock(Cell::new(timestamp(20)?));
    let mut accepted = AcceptRequester;
    let mut deferred = DeferredRequester;
    let requests: [(&mut dyn OpenId4VciCredentialRequester, bool); 2] =
        [(&mut accepted, false), (&mut deferred, true)];
    for (requester, expects_deferred) in requests {
        let mut session = nonce_bound_session()?;
        let token = token_handle(&session)?;
        let prepared = nonce_request(&session)?;
        let providers = CredentialSubmissionProviders {
            clock: &clock,
            proof_verifier: &verifier,
            requester,
        };
        let mut recorded =
            RecordedCredentialRequest::record(&mut session, &prepared, &token, providers)?;
        assert_eq!(recorded.session().state(), &IssuanceState::TokenExchanged);
        let outcome = recorded.submit()?;
        match outcome {
            CredentialSubmissionOutcome::Received(_) => assert!(!expects_deferred),
            CredentialSubmissionOutcome::Deferred(status) => {
                assert!(expects_deferred);
                assert_eq!(status.transaction_id.as_str(), "fixture-transaction");
                assert_eq!(status.interval_seconds, 5);
            }
        }
    }
    Ok(())
}

#[test]
fn recorded_handoff_never_resends_and_retains_the_attempt_for_lookup() -> Result<(), TestError> {
    let mut session = nonce_bound_session()?;
    let token = token_handle(&session)?;
    let prepared = nonce_request(&session)?;
    let verifier = NonceProofVerifier(Some([7; 32]));
    let clock = SubmitClock(Cell::new(timestamp(20)?));
    let mut lost = LostRequester { calls: 0 };
    let providers = CredentialSubmissionProviders {
        clock: &clock,
        proof_verifier: &verifier,
        requester: &mut lost,
    };
    let mut recorded =
        RecordedCredentialRequest::record(&mut session, &prepared, &token, providers)?;
    let response = || CredentialResponse::deferred("fixture-transaction".to_owned(), 5);
    assert!(matches!(
        recorded.reconcile_authenticated_response(response()?),
        Err(error) if error.reason == FlowErrorReason::InvalidTransition
    ));

    for now in [20, 31] {
        clock.0.set(timestamp(now)?);
        assert!(matches!(
            recorded.submit(),
            Err(error) if error.reason == FlowErrorReason::CredentialSubmissionUncertain
        ));
    }
    assert!(matches!(
        recorded.reconcile_authenticated_response(response()?)?,
        CredentialSubmissionOutcome::Deferred(_)
    ));
    assert_eq!(lost.calls, 1);
    Ok(())
}

#[test]
fn recorded_handoff_rejects_an_unrelated_token_before_recording() -> Result<(), TestError> {
    let mut session = nonce_bound_session()?;
    let token = OpenId4VciAccessTokenHandle::from_transport(
        reallyme_wallet_types::NonEmptyIdentifier::new("unrelated-token".to_owned())?,
    );
    let prepared = nonce_request(&session)?;
    let verifier = NonceProofVerifier(Some([7; 32]));
    let clock = SubmitClock(Cell::new(timestamp(20)?));
    let mut requester = LostRequester { calls: 0 };
    let providers = CredentialSubmissionProviders {
        clock: &clock,
        proof_verifier: &verifier,
        requester: &mut requester,
    };
    let result = RecordedCredentialRequest::record(&mut session, &prepared, &token, providers);
    assert!(matches!(
        result,
        Err(error) if error.reason == FlowErrorReason::AccessTokenSessionMismatch
    ));
    assert!(session.credential_request().is_none());
    assert_eq!(requester.calls, 0);
    Ok(())
}

#[test]
fn a_definitive_issuer_refusal_cannot_become_uncertain() -> Result<(), TestError> {
    let mut session = nonce_bound_session()?;
    let token = token_handle(&session)?;
    let prepared = nonce_request(&session)?;
    let verifier = NonceProofVerifier(Some([7; 32]));
    let clock = SubmitClock(Cell::new(timestamp(20)?));
    let providers = CredentialSubmissionProviders {
        clock: &clock,
        proof_verifier: &verifier,
        requester: &mut RejectRequester,
    };
    let mut recorded =
        RecordedCredentialRequest::record(&mut session, &prepared, &token, providers)?;
    for _ in 0..2 {
        assert!(matches!(
            recorded.submit(),
            Err(error) if error.reason == FlowErrorReason::OpenId4VciIssuerTransportRejected
        ));
    }
    let response = CredentialResponse::deferred("fixture-transaction".to_owned(), 5)?;
    assert!(matches!(
        recorded.reconcile_authenticated_response(response),
        Err(error) if error.reason == FlowErrorReason::InvalidTransition
    ));
    Ok(())
}

struct RemappedHolderKeyVerifier<'a> {
    verifier: &'a NonceProofVerifier,
    holder_key: KeyHandleId,
}

impl CredentialRequestProofVerifier for RemappedHolderKeyVerifier<'_> {
    fn verify_credential_request_proof(
        &self,
        request: &openid4vci_types::CredentialRequest,
    ) -> FlowResult<CredentialRequestProofBinding> {
        let mut binding = self.verifier.verify_credential_request_proof(request)?;
        for proof in &mut binding.proofs {
            proof.holder_key_handle_id = self.holder_key.clone();
        }
        Ok(binding)
    }
}

#[test]
fn recorded_dispatch_revalidates_nonce_and_attestation_before_transport() -> Result<(), TestError> {
    for (dispatch_at, expected) in [
        (25, FlowErrorReason::CredentialProofNonceBindingUnavailable),
        (31, FlowErrorReason::InvalidWalletUnitAttestation),
    ] {
        let session = nonce_bound_session()?;
        let token = token_handle(&session)?;
        let request = nonce_request(&session)?;
        let verifier = NonceProofVerifier(Some([7; 32]));
        let recorded =
            record_openid4vci_credential_request(session, &request, timestamp(20)?, &verifier)?;
        let mut transport = LostRequester { calls: 0 };

        let result = submit_recorded_openid4vci_credential_request(
            &recorded,
            &token,
            &request,
            timestamp(dispatch_at)?,
            &verifier,
            &mut transport,
        );
        assert!(matches!(result, Err(error) if error.reason == expected));
        assert_eq!(transport.calls, 0);

        assert!(!recorded
            .credential_submission_started
            .load(std::sync::atomic::Ordering::Acquire));
    }
    Ok(())
}

#[test]
fn recorded_dispatch_accepts_a_fresh_retained_request() -> Result<(), TestError> {
    let session = nonce_bound_session()?;
    let token = token_handle(&session)?;
    let request = nonce_request(&session)?;
    let verifier = NonceProofVerifier(Some([7; 32]));
    let recorded =
        record_openid4vci_credential_request(session, &request, timestamp(20)?, &verifier)?;
    let received = submit_recorded_openid4vci_credential_request(
        &recorded,
        &token,
        &request,
        timestamp(21)?,
        &verifier,
        &mut AcceptRequester,
    )?;
    assert_eq!(received.state(), &IssuanceState::CredentialReceived);
    Ok(())
}

#[test]
fn recorded_dispatch_rejects_a_remapped_holder_key_before_transport() -> Result<(), TestError> {
    let session = nonce_bound_session()?;
    let token = token_handle(&session)?;
    let request = nonce_request(&session)?;
    let verifier = NonceProofVerifier(Some([7; 32]));
    let recorded =
        record_openid4vci_credential_request(session, &request, timestamp(20)?, &verifier)?;
    let remapped = RemappedHolderKeyVerifier {
        verifier: &verifier,
        holder_key: KeyHandleId::new("other-holder-key".to_owned())?,
    };
    let mut transport = LostRequester { calls: 0 };

    let result = submit_recorded_openid4vci_credential_request(
        &recorded,
        &token,
        &request,
        timestamp(21)?,
        &remapped,
        &mut transport,
    );
    assert!(matches!(
        result,
        Err(error) if error.reason == FlowErrorReason::InvalidOpenId4VciState
    ));
    assert_eq!(transport.calls, 0);

    let received = submit_recorded_openid4vci_credential_request(
        &recorded,
        &token,
        &request,
        timestamp(21)?,
        &verifier,
        &mut AcceptRequester,
    )?;
    assert_eq!(received.state(), &IssuanceState::CredentialReceived);
    Ok(())
}

#[test]
fn a_spent_request_stays_uncertain_after_its_nonce_and_attestation_expire() -> Result<(), TestError>
{
    let session = nonce_bound_session()?;
    let token = token_handle(&session)?;
    let request = nonce_request(&session)?;
    let verifier = NonceProofVerifier(Some([7; 32]));
    let recorded =
        record_openid4vci_credential_request(session, &request, timestamp(20)?, &verifier)?;
    let mut transport = LostRequester { calls: 0 };
    for dispatch_at in [20, 31] {
        let result = submit_recorded_openid4vci_credential_request(
            &recorded,
            &token,
            &request,
            timestamp(dispatch_at)?,
            &verifier,
            &mut transport,
        );
        assert!(matches!(
            result,
            Err(error) if error.reason == FlowErrorReason::CredentialSubmissionUncertain
        ));
    }
    assert_eq!(transport.calls, 1);
    Ok(())
}
