// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use crate::{
    capture_prepared_consent, capture_receipt_consent, prepare_consent_request,
    prepare_online_receipt_consent, register_verified_registration_authorization,
    ConsentCaptureStore, ConsentCaptureStoreError, ConsentCaptureStoreErrorReason, ConsentClaim,
    ConsentErrorReason, PreparedConsentRequest, RegistrationAuthorizationError,
    RegistrationAuthorizationFailureReason, RegistrationAuthorizationSource,
    RegistrationAuthorizationVerifier, TrustedConsentClock, UnregisteredAttributePolicy,
    VerifiedRegistrationAuthorization,
};
use reallyme_codec::base64url::bytes_to_base64url;
use reallyme_openid4vp_types::AuthorizationRequestObject;
use reallyme_openid4vp_wallet::{
    verify_signed_request_object, BoundedX509CertificateChain,
    JoseRequestObjectVerificationResolver, JoseSignedRequestObjectVerifier, VerifiedPlatformOrigin,
    VerifiedWalletRequest, WalletAuthorizationRequest, WalletErrorReason, WalletInvocationContext,
};
use reallyme_wallet_types::{
    AttributeName, ConsentAction, ConsentActionKind, ConsentCapture, ConsentDecision,
    ConsentReceipt, ConsentScope, NonEmptyIdentifier, UnixTimestamp, VerifierEntitlement,
};
use std::collections::BTreeSet;
const SECRET: [u8; 32] = [7; 32];
fn time(n: i64) -> UnixTimestamp {
    UnixTimestamp::from_seconds(n).expect("test time")
}
fn scope() -> ConsentScope {
    ConsentScope {
        attributes: vec![AttributeName::new("age".into()).expect("test attribute")],
    }
}
struct Clock(i64);
impl TrustedConsentClock for Clock {
    fn now(&self) -> UnixTimestamp {
        time(self.0)
    }
}
#[path = "verify_consent_certificate_tests.rs"]
mod certificate_verification;
#[path = "consent_certificate_material_tests.rs"]
mod certificates;
use certificate_verification::Resolver;

fn request(state: &str, leaf_digest: &str) -> AuthorizationRequestObject {
    let client = format!("x509_hash:{leaf_digest}");
    serde_json::from_value(serde_json::json!({
        "client_id": client, "iss": client, "aud": ["wallet"],
        "response_type": "vp_token", "response_mode": "dc_api.jwt",
        "nonce": "verifier-nonce-1", "state": state, "iat": 10, "exp": 30,
        "expected_origins": ["https://rp.example"],
        "dcql_query": {"credentials": [{"id":"pid", "format":"mso_mdoc", "meta":{"doctype_value":"org.iso.18013.5.1.mDL"}}]}
    })).expect("test request validates")
}
fn signed(state: &str) -> String {
    let digest = bytes_to_base64url(&crypto_sha2_256::digest(certificates::LEAF_DER).into_bytes());
    sign_request(state, &digest, &[certificates::LEAF_BASE64])
}

fn sign_request(state: &str, leaf_digest: &str, x5c: &[&str]) -> String {
    let protected = bytes_to_base64url(
        &serde_json::to_vec(&serde_json::json!({
            "alg":"ES256", "typ":"oauth-authz-req+jwt", "kid":"test-key", "x5c":x5c
        }))
        .expect("test header"),
    );
    let payload = bytes_to_base64url(
        &serde_json::to_vec(&request(state, leaf_digest)).expect("test payload"),
    );
    let input = format!("{protected}.{payload}");
    let signature =
        reallyme_jose::jws::suites::es256::sign_p256_jose_prehash(&SECRET, input.as_bytes())
            .expect("test signature");
    format!("{input}.{}", bytes_to_base64url(&signature))
}
fn verified(state: &str) -> VerifiedWalletRequest {
    verify_request(&signed(state), Resolver::trusted())
}

fn verify_request(signed: &str, resolver: Resolver) -> VerifiedWalletRequest {
    verify_signed_request_object(
        &JoseSignedRequestObjectVerifier::new(resolver, "wallet".into()),
        signed,
        &WalletInvocationContext::DigitalCredentialsApi(
            VerifiedPlatformOrigin::from_browser_security_context("https://rp.example".into())
                .expect("test origin"),
        ),
        11,
    )
    .expect("public signed verification succeeds")
}
struct Registrar;
impl RegistrationAuthorizationVerifier for Registrar {
    fn verify_registration_authorization(
        &self,
        request: &VerifiedWalletRequest,
        _: UnixTimestamp,
    ) -> Result<VerifiedRegistrationAuthorization, RegistrationAuthorizationError> {
        VerifiedRegistrationAuthorization::new(
            VerifierEntitlement {
                relying_party_id: NonEmptyIdentifier::new("https://rp.example".into())
                    .expect("test RP"),
                authorized_scope: scope(),
                valid_until: time(100),
            },
            request
                .request()
                .client_id
                .clone()
                .expect("verified client"),
            *request
                .x509_request_signer()
                .expect("verified signer")
                .leaf_certificate_sha256(),
            time(10),
            time(40),
            RegistrationAuthorizationSource::RegistrarRecord,
        )
        .map_err(|_| {
            RegistrationAuthorizationError::new(
                RegistrationAuthorizationFailureReason::InvalidProof,
            )
        })
    }
}
fn prepared(request: &VerifiedWalletRequest) -> PreparedConsentRequest {
    prepared_for_action(request, ConsentActionKind::Disclose)
}

fn prepared_for_action(
    request: &VerifiedWalletRequest,
    kind: ConsentActionKind,
) -> PreparedConsentRequest {
    let registered = register_verified_registration_authorization(&Registrar, request, time(11))
        .expect("registered signer");
    prepare_consent_request(
        &registered,
        request,
        scope(),
        vec![ConsentAction {
            kind,
            scope: scope(),
            derivation_id: None,
            derivation_inputs: vec![],
        }],
        UnregisteredAttributePolicy::RejectRequest,
        time(11),
    )
    .expect("public consent preparation")
}
fn decision(prepared: &PreparedConsentRequest, now: i64) -> ConsentCapture {
    let r = prepared.request();
    ConsentCapture {
        relying_party_id: r.relying_party_id.clone(),
        requested_scope: r.requested_scope.clone(),
        selected_action: r.actions[0].clone(),
        request_nonce: r.request_nonce.clone(),
        request_digest: r.request_digest,
        policy_decision: r.policy_decision,
        user_decision: ConsentDecision::Approved,
        captured_at: time(now),
    }
}
#[derive(Default)]
struct Store(BTreeSet<(String, String)>, Vec<ConsentReceipt>);
impl ConsentCaptureStore for Store {
    fn claim_capture(
        &mut self,
        claim: &ConsentClaim<'_>,
        receipt: Option<&ConsentReceipt>,
    ) -> Result<(), ConsentCaptureStoreError> {
        assert!(claim.namespace.as_str().starts_with("client-sha256:"));
        assert_eq!(claim.relying_party_id.as_str(), "https://rp.example");
        assert_eq!(claim.retain_until, time(30));
        if !self.0.insert((
            claim.namespace.as_str().into(),
            claim.request_nonce.as_str().into(),
        )) {
            return Err(ConsentCaptureStoreError::new(
                ConsentCaptureStoreErrorReason::AlreadyClaimed,
            ));
        }
        if let Some(receipt) = receipt {
            self.1.push(receipt.clone());
        }
        Ok(())
    }
}
#[test]
fn real_verified_request_reaches_public_consent_and_final_authorization() {
    let v = verified("state-1");
    const REQUEST_DEADLINE: i64 = 30;
    for now in [REQUEST_DEADLINE - 1, REQUEST_DEADLINE] {
        let p = prepared(&v);
        assert_eq!(p.request().request_nonce.as_str(), "verifier-nonce-1");
        let c = decision(&p, 12);
        let captured = capture_prepared_consent(p, c, &Clock(12), &mut Store::default())
            .expect("capture succeeds");
        let deadline = captured.valid_until();
        assert_eq!(deadline, time(REQUEST_DEADLINE));
        let result = captured.authorize_final_disclosure(&v, scope(), &Clock(now));
        if time(now) < deadline {
            assert_eq!(
                result.expect("final disclosure succeeds").valid_until(),
                deadline
            );
        } else {
            assert!(
                matches!(result, Err(error) if error.reason == ConsentErrorReason::EntitlementExpired)
            );
        }
    }
}
#[test]
fn receipt_lookup_retains_the_verified_claim_coordinates() {
    let request = verified("state-1");
    let prepared = prepared(&request);
    let lookup = prepared.receipt_lookup();
    assert_eq!(lookup.claim_namespace, *prepared.consent_claim().namespace);
    assert_eq!(lookup.relying_party_id, prepared.request().relying_party_id);
    assert_eq!(lookup.request_nonce, prepared.request().request_nonce);
    assert_eq!(lookup.request_digest, prepared.request().request_digest);

    let capture = decision(&prepared, 12);
    let prepared = prepare_online_receipt_consent(prepared);
    let receipt_lookup = prepared.receipt_lookup();
    assert_eq!(receipt_lookup.claim_namespace, lookup.claim_namespace);
    let digest = *prepared.context_digest();
    let recorded = capture_receipt_consent(
        prepared,
        capture,
        digest,
        None,
        &Clock(12),
        &mut Store::default(),
    )
    .expect("capture verified request receipt");
    let capture = &recorded.receipt().capture;
    assert_eq!(capture.relying_party_id, receipt_lookup.relying_party_id);
    assert_eq!(capture.request_nonce, receipt_lookup.request_nonce);
    assert_eq!(capture.request_digest, receipt_lookup.request_digest);
}

#[test]
fn registration_checks_the_verified_signer_path_window_before_using_the_registrar() {
    struct CountingRegistrar(core::cell::Cell<usize>);

    impl RegistrationAuthorizationVerifier for CountingRegistrar {
        fn verify_registration_authorization(
            &self,
            request: &VerifiedWalletRequest,
            now: UnixTimestamp,
        ) -> Result<VerifiedRegistrationAuthorization, RegistrationAuthorizationError> {
            self.0.set(self.0.get() + 1);
            Registrar.verify_registration_authorization(request, now)
        }
    }

    let signed = sign_request(
        "short-intermediate",
        certificates::SHORT_LIVED_INTERMEDIATE_LEAF_DIGEST,
        &certificates::SHORT_LIVED_INTERMEDIATE_X5C,
    );
    let request = verify_request(
        &signed,
        Resolver::with_root(certificates::SHORT_LIVED_INTERMEDIATE_ROOT_PEM),
    );
    let trust = request
        .x509_request_signer()
        .expect("authenticated certificate path")
        .trust_context();
    assert_eq!(trust.evaluated_at_unix(), 11);
    assert_eq!(trust.valid_until_unix(), 20);
    assert_eq!(request.request().exp, Some(30));

    // The registrar decision expires at Unix 40. The signer path alone rules
    // out registration before Unix 11 and after the intermediate expires.
    let registrar = CountingRegistrar(core::cell::Cell::new(0));
    for now in [10, 21] {
        let result = register_verified_registration_authorization(&registrar, &request, time(now));
        assert!(matches!(result, Err(error)
            if error.reason == ConsentErrorReason::RegistrationCertificateStale));
    }
    assert_eq!(registrar.0.get(), 0);

    for now in [11, 20] {
        assert!(
            register_verified_registration_authorization(&registrar, &request, time(now)).is_ok()
        );
    }
    assert_eq!(registrar.0.get(), 2);
}

#[test]
fn verified_request_change_cannot_inherit_the_capture() {
    let v = verified("state-1");
    let p = prepared(&v);
    let c = decision(&p, 12);
    let captured = capture_prepared_consent(p, c, &Clock(12), &mut Store::default())
        .expect("capture succeeds");
    let changed = verified("state-2");
    assert!(
        matches!(captured.authorize_final_disclosure(&changed,scope(),&Clock(13)),Err(e) if e.reason==ConsentErrorReason::RequestBindingMismatch)
    );
}

#[test]
fn qualified_operation_approval_cannot_authorize_a_presentation() {
    let request = verified("state-1");
    for kind in [
        ConsentActionKind::QualifiedSignature,
        ConsentActionKind::QualifiedSeal,
    ] {
        for output in [
            scope(),
            ConsentScope {
                attributes: Vec::new(),
            },
        ] {
            let prepared = prepared_for_action(&request, kind);
            let approval = decision(&prepared, 12);
            let mut store = Store::default();
            let captured = capture_prepared_consent(prepared, approval, &Clock(12), &mut store)
                .expect("qualified operation capture succeeds");
            let plain = captured.authorize_final_disclosure(&request, output.clone(), &Clock(13));
            assert!(
                matches!(plain, Err(error) if error.reason == ConsentErrorReason::FinalDisclosureOutOfScope)
            );

            let prepared = prepared_for_action(&request, kind);
            let approval = decision(&prepared, 12);
            let prepared = prepare_online_receipt_consent(prepared);
            let digest = *prepared.context_digest();
            let mut store = Store::default();
            let captured =
                capture_receipt_consent(prepared, approval, digest, None, &Clock(12), &mut store)
                    .expect("qualified operation receipt capture succeeds");
            let with_receipt =
                captured.authorize_final_disclosure(Some(&request), output, digest, &Clock(13));
            assert!(
                matches!(with_receipt, Err(error) if error.reason == ConsentErrorReason::FinalDisclosureOutOfScope)
            );
            assert_eq!(store.1.len(), 1);
        }
    }
}

#[test]
fn online_receipt_requires_the_original_verified_request_and_context() {
    let request = verified("state-1");
    let changed = verified("state-2");
    for (live, change_context, expected) in [
        (Some(&request), false, None),
        (
            None,
            false,
            Some(ConsentErrorReason::RequestBindingMismatch),
        ),
        (
            Some(&changed),
            false,
            Some(ConsentErrorReason::RequestBindingMismatch),
        ),
        (
            Some(&request),
            true,
            Some(ConsentErrorReason::PolicyContextMismatch),
        ),
    ] {
        let prepared = prepared(&request);
        let approval = decision(&prepared, 12);
        let prepared = prepare_online_receipt_consent(prepared);
        let digest = *prepared.context_digest();
        let mut store = Store::default();
        let captured =
            capture_receipt_consent(prepared, approval, digest, None, &Clock(12), &mut store)
                .expect("online receipt capture succeeds");
        let mut live_digest = digest;
        if change_context {
            live_digest[0] ^= 1;
        }
        let result = captured.authorize_final_disclosure(live, scope(), live_digest, &Clock(13));
        assert_eq!(result.as_ref().err().map(|error| error.reason), expected);
        if let Ok(authorized) = result {
            assert_eq!(authorized.disclosed_scope(), &scope());
            assert_eq!(authorized.valid_until(), time(30));
        }
        assert_eq!(store.1.len(), 1);
    }
}
#[test]
fn real_request_expiry_is_checked_before_capture_store() {
    let v = verified("state-1");
    let p = prepared(&v);
    let c = decision(&p, 30);
    let mut store = Store::default();
    assert!(
        matches!(capture_prepared_consent(p,c,&Clock(30),&mut store),Err(e) if e.reason==ConsentErrorReason::RequestExpired)
    );
    assert!(store.0.is_empty());
}

#[test]
fn receipt_capture_refuses_an_action_the_holder_was_not_offered() {
    let request = verified("state-1");
    let prepared = prepared(&request);
    let mut approval = decision(&prepared, 12);
    approval.selected_action.kind = ConsentActionKind::QualifiedSignature;
    let prepared = prepare_online_receipt_consent(prepared);
    let digest = *prepared.context_digest();
    let mut store = Store::default();

    let result = capture_receipt_consent(prepared, approval, digest, None, &Clock(12), &mut store);

    assert!(
        matches!(result, Err(error) if error.reason == ConsentErrorReason::RequestBindingMismatch)
    );
    assert!(store.0.is_empty());
    assert!(store.1.is_empty());
}
#[test]
fn both_public_capture_forms_share_the_signed_verifier_nonce() {
    for receipt_first in [true, false] {
        let v = verified("state-1");
        let mut store = Store::default();
        for second in [false, true] {
            let p = prepared(&v);
            let c = decision(&p, 12);
            let result = if receipt_first != second {
                let p = prepare_online_receipt_consent(p);
                let digest = *p.context_digest();
                capture_receipt_consent(p, c, digest, None, &Clock(12), &mut store).map(|_| ())
            } else {
                capture_prepared_consent(p, c, &Clock(12), &mut store).map(|_| ())
            };
            if second {
                assert!(
                    matches!(result,Err(e) if e.reason==ConsentErrorReason::CaptureAlreadyUsed)
                );
            } else {
                result.expect("first capture succeeds");
            }
        }
        assert_eq!(store.0.len(), 1);
        assert_eq!(store.1.len(), usize::from(receipt_first));
    }
}

#[test]
fn certificate_path_requires_the_configured_root_and_actual_signature() {
    let chain = BoundedX509CertificateChain::new(vec![certificates::LEAF_DER.to_vec()])
        .expect("bounded real certificate");
    assert!(Resolver::trusted()
        .resolve_request_object_verification("", None, Some(&chain), 11)
        .is_ok());
    let wrong = Resolver::with_root(certificates::OTHER_ROOT_PEM)
        .resolve_request_object_verification("", None, Some(&chain), 11);
    assert!(
        matches!(wrong, Err(error) if error.reason() == WalletErrorReason::X509CertificatePathRejected)
    );

    let mut tampered = certificates::LEAF_DER.to_vec();
    *tampered.last_mut().expect("nonempty certificate") ^= 1;
    let chain = BoundedX509CertificateChain::new(vec![tampered]).expect("bounded bytes");
    let result =
        Resolver::trusted().resolve_request_object_verification("", None, Some(&chain), 11);
    assert!(
        matches!(result, Err(error) if error.reason() == WalletErrorReason::X509CertificatePathRejected)
    );
}

#[test]
fn certificate_validity_and_der_are_not_replaced_by_trust_receipts() {
    let chain = BoundedX509CertificateChain::new(vec![certificates::LEAF_DER.to_vec()])
        .expect("bounded real certificate");
    for now in [9, 101] {
        let result =
            Resolver::trusted().resolve_request_object_verification("", None, Some(&chain), now);
        assert!(
            matches!(result, Err(error) if error.reason() == WalletErrorReason::X509CertificatePathRejected)
        );
    }
    let malformed = BoundedX509CertificateChain::new(vec![b"test".to_vec()])
        .expect("bounded bytes still require DER validation");
    let result =
        Resolver::trusted().resolve_request_object_verification("", None, Some(&malformed), 11);
    assert!(
        matches!(result, Err(error) if error.reason() == WalletErrorReason::MalformedX509CertificateChain)
    );
}
