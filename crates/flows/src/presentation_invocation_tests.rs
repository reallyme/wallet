// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Barrier,
};

use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_openid4vp_types::ClientIdentifier;
use reallyme_openid4vp_wallet::{
    verify_signed_request_object, BoundedX509CertificateChain, JoseRequestObjectVerification,
    JoseRequestObjectVerificationResolver, JoseSignedRequestObjectVerifier,
    TrustedX509RequestObjectSigner, VerifiedWalletRequest, WalletAuthorizationRequest, WalletError,
    WalletErrorReason, WalletInvocationContext, X509RequestObjectTrustDecision,
    X509TrustDecisionContext,
};
use reallyme_wallet_consent::{
    prepare_consent_request, register_verified_registration_authorization, AuthorizedDisclosure,
    ConsentCaptureStore, ConsentCaptureStoreError, ConsentCaptureStoreErrorReason, ConsentClaim,
    PreparedConsentRequest, RegistrationAuthorizationError, RegistrationAuthorizationFailureReason,
    RegistrationAuthorizationSource, RegistrationAuthorizationVerifier,
    UnregisteredAttributePolicy, VerifiedRegistrationAuthorization,
};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::presentation_invocation::{
    decode_presentation_invocation_completion, decode_presentation_invocation_consent,
    encode_presentation_invocation_decision, encode_presentation_invocation_input,
    PresentationInvocationDecision, PresentationSelection,
};
use reallyme_wallet_types::{
    AttributeName, ConsentAction, ConsentActionKind, ConsentReceipt, ConsentScope,
    VerifierEntitlement,
};
use zeroize::Zeroizing;

use super::{
    audit_rejected, fence, refused, time, Cell, Clock, Fence, Log, NonEmptyIdentifier,
    PresentationExecutionError, PresentationExecutionErrorReason, PresentationExecutionResult,
    UnixTimestamp, WalletExecutionAuthorization, WalletExecutionError, WalletExecutionFence,
    WalletExecutionGeneration,
};
use crate::presentation_execution::{
    begin_presentation_invocation, ConfirmedPresentation, PendingPresentationInvocation,
    PresentationAcceptanceLookup, PresentationInvocationAuthority, PresentationInvocationDispatch,
    PresentationReconciliationJournal,
};
use crate::{FlowError, FlowErrorReason, FlowResult};

#[path = "presentation_acceptance_tests.rs"]
mod acceptance;
use acceptance::fixture_acceptance;
#[path = "presentation_sd_jwt_replay_tests.rs"]
mod sd_jwt_replay;

const CERTIFICATE_FIXTURE: &[u8] = b"fixture leaf authenticated by the test trust adapter";
const SIGNING_KEY: [u8; 32] = [7; 32];
const WALLET: &str = "wallet-test";
const RECORD: &str = "credential-test";
const ENDPOINT: &str = "https://verifier.example/response";
const OPERATION_ID: [u8; 32] = [0x42; 32];

struct Resolver {
    jwk: reallyme_crypto::jwk::Jwk,
    public_key: Vec<u8>,
}

impl JoseRequestObjectVerificationResolver for Resolver {
    fn resolve_request_object_verification(
        &self,
        _: &str,
        _: Option<&ClientIdentifier>,
        chain: Option<&BoundedX509CertificateChain>,
        _: u64,
    ) -> Result<JoseRequestObjectVerification, WalletError> {
        // The host trust adapter is separated from signed request verification.
        // Only the synthetic fixture chain is trusted by this test adapter.
        let chain = chain
            .filter(|chain| chain.leaf_der() == CERTIFICATE_FIXTURE)
            .ok_or_else(|| WalletError::new(WalletErrorReason::MissingX509CertificateChain))?;
        let signer = TrustedX509RequestObjectSigner::new(
            chain.clone(),
            self.public_key.clone(),
            vec!["verifier.example".to_owned()],
            X509TrustDecisionContext::new(1, [1; 32], [2; 32], 10, 50)?,
        )?;
        Ok(
            JoseRequestObjectVerification::new(self.jwk.clone(), self.public_key.clone())
                .with_x509_trust_decision(X509RequestObjectTrustDecision::Trusted(signer)),
        )
    }
}

fn verified(state: &str) -> PresentationExecutionResult<VerifiedWalletRequest> {
    verified_with_query(
        state,
        &serde_json::json!({"id":"pid", "format":"mso_mdoc", "meta":{"doctype_value":"org.iso.18013.5.1.mDL"}}),
    )
}

fn verified_with_query(
    state: &str,
    query: &serde_json::Value,
) -> PresentationExecutionResult<VerifiedWalletRequest> {
    let (public_key, _) =
        reallyme_crypto::p256::generate_p256_keypair_from_secret_key(&SIGNING_KEY)
            .map_err(|_| refused())?;
    let jwk = reallyme_crypto::jwk::p256_public_key_to_jwk(
        &public_key,
        reallyme_crypto::jwk::JwkOptions {
            alg: true,
            use_sig: true,
            use_enc: false,
            kid: Some("fixture".to_owned()),
        },
    )
    .map_err(|_| refused())?;
    let client = format!(
        "x509_hash:{}",
        bytes_to_base64url(&crypto_sha2_256::digest(CERTIFICATE_FIXTURE).into_bytes())
    );
    let certificate = reallyme_codec::base64::bytes_to_base64(CERTIFICATE_FIXTURE);
    let header = serde_json::json!({
        "alg": "ES256", "typ": "oauth-authz-req+jwt", "kid": "fixture", "x5c": [certificate]
    });
    let payload = serde_json::json!({
        "client_id": client, "iss": client, "aud": ["wallet"],
        "response_type": "vp_token", "response_mode": "direct_post", "response_uri": ENDPOINT,
        "nonce": "verifier-nonce-1", "state": state, "iat": 10, "exp": 30,
        "dcql_query": {"credentials": [query]}
    });
    let encoded = |value: &serde_json::Value| -> PresentationExecutionResult<String> {
        Ok(bytes_to_base64url(
            &serde_json::to_vec(value).map_err(|_| refused())?,
        ))
    };
    let input = format!("{}.{}", encoded(&header)?, encoded(&payload)?);
    let signature =
        reallyme_jose::jws::suites::es256::sign_p256_jose_prehash(&SIGNING_KEY, input.as_bytes())
            .map_err(|_| refused())?;
    let compact = format!("{input}.{}", bytes_to_base64url(&signature));
    verify_signed_request_object(
        &JoseSignedRequestObjectVerifier::new(
            Resolver {
                jwk: reallyme_crypto::jwk::Jwk::Ec(jwk),
                public_key,
            },
            "wallet".to_owned(),
        ),
        &compact,
        &WalletInvocationContext::ProtocolTransport,
        11,
    )
    .map_err(|_| refused())
}

fn attribute_scope() -> PresentationExecutionResult<ConsentScope> {
    Ok(ConsentScope {
        attributes: vec![AttributeName::new("age".to_owned()).map_err(|_| refused())?],
    })
}

struct Registrar;

impl RegistrationAuthorizationVerifier for Registrar {
    fn verify_registration_authorization(
        &self,
        request: &VerifiedWalletRequest,
        now: UnixTimestamp,
    ) -> Result<VerifiedRegistrationAuthorization, RegistrationAuthorizationError> {
        let rejected = || {
            RegistrationAuthorizationError::new(
                RegistrationAuthorizationFailureReason::InvalidProof,
            )
        };
        let entitlement = VerifierEntitlement {
            relying_party_id: NonEmptyIdentifier::try_from("https://verifier.example")
                .map_err(|_| rejected())?,
            authorized_scope: attribute_scope().map_err(|_| rejected())?,
            valid_until: time(40).map_err(|_| rejected())?,
        };
        let client = request.request().client_id.as_ref().ok_or_else(rejected)?;
        let signer = request.x509_request_signer().ok_or_else(rejected)?;
        VerifiedRegistrationAuthorization::new(
            entitlement,
            client.clone(),
            *signer.leaf_certificate_sha256(),
            now,
            time(40).map_err(|_| rejected())?,
            RegistrationAuthorizationSource::RegistrarRecord,
        )
        .map_err(|_| rejected())
    }
}

#[derive(Default)]
struct Authority {
    approved: Cell<bool>,
    authentication_called: Cell<bool>,
    authenticated_challenge: Cell<Option<[u8; 32]>>,
    dispatch_checked: Cell<bool>,
    withdraw_before_transport: Cell<bool>,
    dispatch_deadline: Cell<Option<UnixTimestamp>>,
    encoded: Cell<bool>,
    encode_sd_jwt: bool,
}

impl PresentationInvocationAuthority for Authority {
    fn prepare_consent(
        &self,
        wallet: &NonEmptyIdentifier,
        request: &VerifiedWalletRequest,
        records: &[PresentationSelection],
        now: UnixTimestamp,
    ) -> PresentationExecutionResult<PreparedConsentRequest> {
        if wallet.as_str() != WALLET
            || !matches!(records, [record] if record.credential_id().as_str() == RECORD)
        {
            return Err(refused());
        }
        let entitlement = register_verified_registration_authorization(&Registrar, request, now)
            .map_err(|_| refused())?;
        let scope = attribute_scope()?;
        let actions = vec![ConsentAction {
            kind: ConsentActionKind::Disclose,
            scope: scope.clone(),
            derivation_id: None,
            derivation_inputs: Vec::new(),
        }];
        prepare_consent_request(
            &entitlement,
            request,
            scope,
            actions,
            UnregisteredAttributePolicy::RejectRequest,
            now,
        )
        .map_err(|_| refused())
    }

    fn authenticate_holder(
        &self,
        wallet: &NonEmptyIdentifier,
        challenge: &[u8],
        index: u32,
    ) -> PresentationExecutionResult<()> {
        self.authentication_called.set(true);
        if !self.approved.get() || wallet.as_str() != WALLET || index != 0 || challenge.is_empty() {
            return Err(PresentationExecutionError::new(
                PresentationExecutionErrorReason::HolderDenied,
            ));
        }
        self.authenticated_challenge
            .set(Some(crypto_sha2_256::digest(challenge).into_bytes()));
        Ok(())
    }

    fn authorize_dispatch(
        &self,
        authorization: &WalletExecutionAuthorization,
        request: &VerifiedWalletRequest,
        challenge: &[u8],
        action: u32,
        _: UnixTimestamp,
    ) -> PresentationExecutionResult<UnixTimestamp> {
        self.dispatch_checked.set(true);
        if self.withdraw_before_transport.get() {
            self.approved.set(false);
        }
        let challenge_digest = crypto_sha2_256::digest(challenge).into_bytes();
        if authorization.wallet().as_str() != WALLET
            || authorization.operation_id() != &OPERATION_ID
            || request.request().response_uri.as_deref() != Some(ENDPOINT)
            || action != 0
            || self.authenticated_challenge.get() != Some(challenge_digest)
            || !self.approved.get()
        {
            return Err(PresentationExecutionError::new(
                PresentationExecutionErrorReason::HolderDenied,
            ));
        }
        self.dispatch_deadline.get().map_or_else(|| time(30), Ok)
    }

    fn encode_authorized_response(
        &self,
        wallet: &NonEmptyIdentifier,
        request: &VerifiedWalletRequest,
        selection: &[PresentationSelection],
        disclosure: &AuthorizedDisclosure,
    ) -> FlowResult<Zeroizing<Vec<u8>>> {
        self.encoded.set(true);
        if wallet.as_str() != WALLET
            || !matches!(selection, [record] if record.credential_id().as_str() == RECORD)
            || !matches!(&disclosure.disclosed_scope().attributes[..], [attribute] if attribute.as_str() == "age")
        {
            return Err(FlowError::new(
                FlowErrorReason::InvalidPresentationSatisfaction,
            ));
        }
        if self.encode_sd_jwt {
            return sd_jwt_replay::encode_authorized_sd_jwt(request, disclosure);
        }
        Ok(Zeroizing::new(b"vp_token=fixture".to_vec()))
    }
}

#[derive(Default)]
struct Persistence {
    claimed: bool,
}

impl ConsentCaptureStore for Persistence {
    fn claim_capture(
        &mut self,
        _: &ConsentClaim<'_>,
        _: Option<&ConsentReceipt>,
    ) -> Result<(), ConsentCaptureStoreError> {
        if self.claimed {
            return Err(ConsentCaptureStoreError::new(
                ConsentCaptureStoreErrorReason::AlreadyClaimed,
            ));
        }
        self.claimed = true;
        Ok(())
    }
}

impl PresentationReconciliationJournal for Fence {
    fn reserve_before_dispatch(
        &self,
        authorization: &WalletExecutionAuthorization,
        bytes: &[u8],
    ) -> Result<(), WalletExecutionError> {
        assert_eq!(authorization.operation_id(), &OPERATION_ID);
        assert_eq!(authorization.wallet().as_str(), WALLET);
        assert!(!bytes.is_empty());
        self.reserve_execution(authorization)?;
        self.journal.replace(Some(Zeroizing::new(bytes.to_vec())));
        if self.lose_reservation_ack.get() {
            return Err(WalletExecutionError::new(
                reallyme_wallet_lifecycle::WalletExecutionErrorReason::Unavailable,
            ));
        }
        Ok(())
    }
}

fn begin_input(
    credential_id: &str,
    claim: &str,
) -> PresentationExecutionResult<Zeroizing<Vec<u8>>> {
    encode_presentation_invocation_input(&pb::BeginPresentationInvocationRequest {
        operation_id: OPERATION_ID.to_vec().into(),
        selections: vec![pb::PresentationCredentialSelection {
            credential_query_id: "pid".to_owned().into(),
            credential_id: credential_id.to_owned().into(),
            claim_attributes: vec![claim.to_owned().into()].into(),
        }]
        .into(),
    })
    .map_err(|_| refused())
}

fn reply(
    challenge: &[u8],
    action_index: Option<u32>,
) -> PresentationExecutionResult<Zeroizing<Vec<u8>>> {
    let decoded = decode_presentation_invocation_consent(challenge).map_err(|_| refused())?;
    encode_presentation_invocation_decision(
        &decoded,
        action_index.map_or(
            PresentationInvocationDecision::Reject,
            PresentationInvocationDecision::Approve,
        ),
    )
    .map_err(|_| refused())
}

fn wallet() -> PresentationExecutionResult<NonEmptyIdentifier> {
    NonEmptyIdentifier::try_from(WALLET).map_err(|_| refused())
}

#[test]
fn dispatches_only_the_consented_selection_and_returns_a_durable_result(
) -> PresentationExecutionResult<()> {
    let request = verified("first")?;
    let clock = Clock(Cell::new(time(12)?));
    let fence = fence(1)?;
    let authority = Authority::default();
    authority.approved.set(true);
    let begin = begin_input(RECORD, "age")?;
    let invocation =
        begin_presentation_invocation(&begin, wallet()?, &request, &authority, &fence, &clock)?;
    let approval = reply(invocation.consent_challenge(), Some(0))?;
    let mut claims = Persistence::default();
    let approved = invocation.approve(&approval, &mut claims)?;
    assert!(claims.claimed && authority.encoded.get());
    assert!(!fence.reserved.get() && !authority.dispatch_checked.get());
    assert!(core::ptr::eq(approved.verified_request(), &request));
    assert!(matches!(
        approved.selections(),
        [selection] if selection.credential_id().as_str() == RECORD
    ));
    assert_eq!(approved.disclosed_scope(), &attribute_scope()?);
    let dispatched = approved.dispatch(|auth, endpoint, body, _| {
        assert!(fence.reserved.get() && authority.dispatch_checked.get());
        assert_eq!(auth.wallet().as_str(), WALLET);
        assert_eq!(endpoint, ENDPOINT);
        assert_eq!(body, b"vp_token=fixture");
        Ok(fixture_acceptance(auth))
    })?;
    let PresentationInvocationDispatch::Accepted(mut receipt) = dispatched else {
        return Err(refused());
    };
    assert!(claims.claimed && fence.journal.borrow().is_some() && authority.encoded.get());
    assert!(!fence.completed.get());
    let mut audit = Log {
        entry: None,
        lose_response: true,
        reject: false,
    };
    let bytes = receipt.complete(&mut audit)?;
    let result = decode_presentation_invocation_completion(&bytes).map_err(|_| refused())?;
    let logged = audit.entry.as_ref().ok_or_else(audit_rejected)?;
    assert_eq!(result.as_str(), logged.id.as_str());
    assert!(
        matches!(logged.disclosed_attributes.as_slice(), [attribute] if attribute.name.as_str() == "age")
    );
    assert!(!result.as_str().contains(RECORD));
    assert!(fence.completed.get());

    let repeat =
        begin_presentation_invocation(&begin, wallet()?, &request, &authority, &fence, &clock)?;
    let replay_sent = Cell::new(false);
    let repeated = repeat.continue_and_dispatch(&approval, &mut claims, |_, _, _, _| {
        replay_sent.set(true);
        Err(refused())
    });
    assert!(matches!(repeated, Err(error) if error == refused()));
    assert!(!replay_sent.get());
    Ok(())
}

#[test]
fn denies_unowned_selection_wrong_scope_and_wrong_continuation() -> PresentationExecutionResult<()>
{
    let request = verified("first")?;
    let other = verified("second")?;
    let clock = Clock(Cell::new(time(12)?));
    let fence = fence(1)?;
    let authority = Authority::default();
    for (record, claim) in [("other-wallet-record", "age"), (RECORD, "name")] {
        let start = begin_presentation_invocation(
            &begin_input(record, claim)?,
            wallet()?,
            &request,
            &authority,
            &fence,
            &clock,
        );
        assert!(matches!(start, Err(error) if error == refused()));
    }
    let input = begin_input(RECORD, "age")?;
    let correct =
        begin_presentation_invocation(&input, wallet()?, &request, &authority, &fence, &clock)?;
    let different =
        begin_presentation_invocation(&input, wallet()?, &other, &authority, &fence, &clock)?;
    let wrong = reply(different.consent_challenge(), Some(0))?;
    let mut claims = Persistence::default();
    let called = Cell::new(false);
    let result = correct.continue_and_dispatch(&wrong, &mut claims, |_, _, _, _| {
        called.set(true);
        Err(refused())
    });
    assert!(matches!(result, Err(error) if error == refused()));
    assert!(!called.get() && !authority.authentication_called.get() && !claims.claimed);
    Ok(())
}

#[test]
fn stale_generation_or_holder_denial_never_mints_consent_or_sends(
) -> PresentationExecutionResult<()> {
    let request = verified("first")?;
    let clock = Clock(Cell::new(time(12)?));
    let fence = fence(1)?;
    let authority = Authority::default();
    let input = begin_input(RECORD, "age")?;
    for (action_index, stale, reason) in [
        (None, false, PresentationExecutionErrorReason::HolderDenied),
        (
            Some(0),
            false,
            PresentationExecutionErrorReason::HolderDenied,
        ),
        (
            Some(0),
            true,
            PresentationExecutionErrorReason::ExecutionRefused,
        ),
    ] {
        authority.authentication_called.set(false);
        let invocation =
            begin_presentation_invocation(&input, wallet()?, &request, &authority, &fence, &clock)?;
        let response = reply(invocation.consent_challenge(), action_index)?;
        if stale {
            fence
                .generation
                .set(WalletExecutionGeneration::new([2; 32]).map_err(|_| refused())?);
        }
        let mut claims = Persistence::default();
        let called = Cell::new(false);
        let result = invocation.continue_and_dispatch(&response, &mut claims, |_, _, _, _| {
            called.set(true);
            Err(refused())
        });
        assert!(matches!(result, Err(error) if error.reason == reason));
        assert_eq!(
            authority.authentication_called.get(),
            action_index.is_some() && !stale
        );
        assert!(
            !called.get()
                && !claims.claimed
                && fence.journal.borrow().is_none()
                && !authority.encoded.get()
        );
    }
    Ok(())
}

#[test]
fn withdrawal_after_durable_reservation_refuses_transport_and_spends_the_attempt(
) -> PresentationExecutionResult<()> {
    let request = verified("first")?;
    let clock = Clock(Cell::new(time(12)?));
    let fence = fence(1)?;
    let authority = Authority::default();
    authority.approved.set(true);
    let command = begin_input(RECORD, "age")?;
    let invocation =
        begin_presentation_invocation(&command, wallet()?, &request, &authority, &fence, &clock)?;
    let decision = reply(invocation.consent_challenge(), Some(0))?;
    let mut claims = Persistence::default();
    authority.withdraw_before_transport.set(true);
    let transport_called = Cell::new(false);
    let result = invocation.continue_and_dispatch(&decision, &mut claims, |_, _, _, _| {
        transport_called.set(true);
        Err(refused())
    });
    assert!(matches!(
        result,
        Err(error) if error.reason == PresentationExecutionErrorReason::HolderDenied
    ));
    assert!(authority.authentication_called.get() && authority.dispatch_checked.get());
    assert!(claims.claimed && fence.journal.borrow().is_some());
    assert!(fence.reserved.get() && fence.completed.get());
    assert!(!transport_called.get());

    authority.approved.set(true);
    authority.withdraw_before_transport.set(false);
    let restarted =
        begin_presentation_invocation(&command, wallet()?, &request, &authority, &fence, &clock)?;
    let retry = restarted.continue_and_dispatch(&decision, &mut claims, |_, _, _, _| {
        transport_called.set(true);
        Err(refused())
    });
    assert!(matches!(retry, Err(error) if error == refused()));
    assert!(!transport_called.get());
    Ok(())
}

#[test]
fn authorization_expiring_at_dispatch_is_terminal_without_transport(
) -> PresentationExecutionResult<()> {
    let request = verified("first")?;
    let clock = Clock(Cell::new(time(12)?));
    let fence = fence(1)?;
    let authority = Authority::default();
    authority.approved.set(true);
    authority.dispatch_deadline.set(Some(time(13)?));
    let command = begin_input(RECORD, "age")?;
    let invocation =
        begin_presentation_invocation(&command, wallet()?, &request, &authority, &fence, &clock)?;
    let decision = reply(invocation.consent_challenge(), Some(0))?;
    let approved = invocation.approve(&decision, &mut Persistence::default())?;
    clock.0.set(time(13)?);
    let called = Cell::new(false);
    let result = approved.dispatch(|_, _, _, _| {
        called.set(true);
        Err(refused())
    });
    assert!(matches!(
        result,
        Err(error) if error.reason == PresentationExecutionErrorReason::Flow(FlowErrorReason::PresentationConsentExpired)
    ));
    assert!(authority.dispatch_checked.get() && fence.completed.get());
    assert!(!called.get());
    Ok(())
}

#[test]
fn approved_handoff_rejects_wallet_generation_changes_before_reserving_dispatch(
) -> PresentationExecutionResult<()> {
    let request = verified("first")?;
    let clock = Clock(Cell::new(time(12)?));
    let fence = fence(1)?;
    let authority = Authority::default();
    authority.approved.set(true);
    let command = begin_input(RECORD, "age")?;
    let invocation =
        begin_presentation_invocation(&command, wallet()?, &request, &authority, &fence, &clock)?;
    let decision = reply(invocation.consent_challenge(), Some(0))?;
    let mut claims = Persistence::default();
    let approved = invocation.approve(&decision, &mut claims)?;
    fence
        .generation
        .set(WalletExecutionGeneration::new([2; 32]).map_err(|_| refused())?);
    let called = Cell::new(false);
    let result = approved.dispatch(|_, _, _, _| {
        called.set(true);
        Err(refused())
    });
    assert!(matches!(result, Err(error) if error == refused()));
    assert!(claims.claimed);
    assert!(!fence.reserved.get() && !authority.dispatch_checked.get() && !called.get());
    Ok(())
}

struct SharedNonceClaim<'a>(&'a AtomicBool);

impl ConsentCaptureStore for SharedNonceClaim<'_> {
    fn claim_capture(
        &mut self,
        _: &ConsentClaim<'_>,
        _: Option<&ConsentReceipt>,
    ) -> Result<(), ConsentCaptureStoreError> {
        self.0
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .map(|_| ())
            .map_err(|_| {
                ConsentCaptureStoreError::new(ConsentCaptureStoreErrorReason::AlreadyClaimed)
            })
    }
}

#[test]
fn simultaneous_invocations_can_claim_the_same_verified_nonce_only_once(
) -> PresentationExecutionResult<()> {
    let start = Barrier::new(2);
    let claimed = AtomicBool::new(false);
    let sent = AtomicUsize::new(0);
    let invocation = || {
        start.wait();
        let request = verified("first")?;
        let clock = Clock(Cell::new(time(12)?));
        let fence = fence(1)?;
        let authority = Authority::default();
        authority.approved.set(true);
        let command = begin_input(RECORD, "age")?;
        let invocation = begin_presentation_invocation(
            &command,
            wallet()?,
            &request,
            &authority,
            &fence,
            &clock,
        )?;
        let decision = reply(invocation.consent_challenge(), Some(0))?;
        let result = invocation.continue_and_dispatch(
            &decision,
            &mut SharedNonceClaim(&claimed),
            |authorization, _, _, _| {
                sent.fetch_add(1, Ordering::SeqCst);
                Ok(fixture_acceptance(authorization))
            },
        );
        match result {
            Ok(PresentationInvocationDispatch::Accepted(_)) => {
                assert!(authority.encoded.get());
                Ok(true)
            }
            Err(error) if error == refused() => {
                assert!(!authority.encoded.get());
                Ok(false)
            }
            _ => Err(refused()),
        }
    };
    let (first, second) =
        std::thread::scope(|scope| -> PresentationExecutionResult<(bool, bool)> {
            let first = scope.spawn(invocation);
            let second = scope.spawn(invocation);
            Ok((
                first.join().map_err(|_| refused())??,
                second.join().map_err(|_| refused())??,
            ))
        })?;
    assert_ne!(first, second);
    assert_eq!(sent.load(Ordering::SeqCst), 1);
    Ok(())
}

struct Lookup {
    accepted: Option<[u8; 32]>,
}

impl PresentationAcceptanceLookup<Zeroizing<Vec<u8>>> for Lookup {
    fn lookup_accepted(
        &mut self,
        endpoint: &str,
        _: &WalletExecutionAuthorization,
    ) -> PresentationExecutionResult<Option<ConfirmedPresentation<Zeroizing<Vec<u8>>>>> {
        assert_eq!(endpoint, ENDPOINT);
        Ok(self.accepted.map(|commitment| {
            ConfirmedPresentation::new(OPERATION_ID, commitment, Zeroizing::new(Vec::new()))
        }))
    }
}

#[test]
fn uncertain_acceptance_restores_lookup_only_and_completes_the_original_result(
) -> PresentationExecutionResult<()> {
    let request = verified("first")?;
    let clock = Clock(Cell::new(time(12)?));
    let fence = fence(1)?;
    let authority = Authority::default();
    authority.approved.set(true);
    let command = begin_input(RECORD, "age")?;
    let invocation =
        begin_presentation_invocation(&command, wallet()?, &request, &authority, &fence, &clock)?;
    let response = reply(invocation.consent_challenge(), Some(0))?;
    let mut claims = Persistence::default();
    let delivered = Cell::new(None);
    let uncertain =
        PresentationExecutionError::new(PresentationExecutionErrorReason::TransportUncertain);
    let outcome = invocation.continue_and_dispatch(&response, &mut claims, |auth, _, _, _| {
        delivered.set(Some(*auth.input_commitment()));
        Err(uncertain)
    })?;
    assert!(
        matches!(outcome, PresentationInvocationDispatch::Uncertain(_, error) if error == uncertain)
    );
    assert!(!fence.completed.get());
    let journal = fence.journal.borrow();
    let saved = journal.as_deref().ok_or_else(refused)?;
    assert!(
        PendingPresentationInvocation::restore_from_journal(&wallet()?, &[1; 32], saved).is_err()
    );
    let restored =
        PendingPresentationInvocation::restore_from_journal(&wallet()?, &OPERATION_ID, saved)?;
    let mut audit = Log {
        entry: None,
        lose_response: false,
        reject: false,
    };
    let mut lookup = Lookup { accepted: None };
    assert!(restored
        .reconcile(&mut lookup, &fence, &mut audit)?
        .is_none());
    assert!(audit.entry.is_none());
    lookup.accepted = Some([1; 32]);
    assert!(matches!(
        restored.reconcile(&mut lookup, &fence, &mut audit),
        Err(error) if error.reason == PresentationExecutionErrorReason::AcceptanceBindingMismatch
    ));
    assert!(!fence.completed.get() && audit.entry.is_none());
    lookup.accepted = delivered.get();
    let bytes = restored
        .reconcile(&mut lookup, &fence, &mut audit)?
        .ok_or_else(refused)?;
    let result = decode_presentation_invocation_completion(&bytes).map_err(|_| refused())?;
    assert!(fence.completed.get());
    assert_eq!(
        result.as_str(),
        audit.entry.as_ref().ok_or_else(audit_rejected)?.id.as_str()
    );
    Ok(())
}
