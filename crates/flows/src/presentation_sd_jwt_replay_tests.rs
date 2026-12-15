// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use reallyme_crypto::jwk::{p256_public_key_to_jwk, Jwk, JwkOptions};
use reallyme_openid4vp_types::{PresentationValue, VpToken};
use reallyme_openid4vp_wallet::{
    build_authorization_response, TransactionDataPresentationVerificationContext,
    TransactionDataPresentationVerifier, VerifiedWalletRequest, WalletAuthorizationRequest,
    WalletError, WalletErrorReason, WalletSelectedPresentation, WalletSelectedPresentationSet,
};
use reallyme_sd_jwt::{
    build_key_binding_jwt, decode_disclosure, issue_sd_jwt, parse_sd_jwt_or_kb_compact,
    select_sd_jwt_disclosures_exact_scope, serialize_sd_jwt_kb_compact, DecoyPolicy,
    DisclosureKind, KeyBindingJwtBuildOptions, SdJwtClaimPathComponent, SdJwtDisclosureStrategy,
    SdJwtIssuanceInput, SdJwtIssuancePolicy, SdJwtIssuerType, SdJwtOrKbCompact,
    SdJwtProcessingPolicy, SecureRandomSaltSource,
};
use reallyme_wallet_consent::AuthorizedDisclosure;
use zeroize::Zeroizing;

use super::{
    begin_input, begin_presentation_invocation, fence, fixture_acceptance, refused, reply, time,
    verified_with_query, wallet, Authority, Cell, Clock, FlowError, FlowErrorReason, FlowResult,
    Persistence, PresentationExecutionResult, PresentationInvocationDispatch, ENDPOINT, RECORD,
};

const ISSUER_KEY: [u8; 32] = [8; 32];
const HOLDER_KEY: [u8; 32] = [9; 32];
const ISSUER: &str = "https://issuer.example";
const TYPE: &str = "urn:example:synthetic-pid";

struct NoTransactionData;

impl TransactionDataPresentationVerifier for NoTransactionData {
    fn verify_transaction_data_presentation(
        &self,
        _: TransactionDataPresentationVerificationContext<'_>,
    ) -> Result<(), WalletError> {
        Err(WalletError::new(
            WalletErrorReason::InvalidTransactionDataResponse,
        ))
    }
}

fn encoding_error() -> FlowError {
    FlowError::new(FlowErrorReason::InvalidPresentationSatisfaction)
}

fn public_jwk(key: &[u8; 32]) -> FlowResult<Jwk> {
    let (public, _) = reallyme_crypto::p256::generate_p256_keypair_from_secret_key(key)
        .map_err(|_| encoding_error())?;
    p256_public_key_to_jwk(
        &public,
        JwkOptions {
            alg: true,
            use_sig: true,
            use_enc: false,
            kid: None,
        },
    )
    .map(Jwk::Ec)
    .map_err(|_| encoding_error())
}

pub(super) fn encode_authorized_sd_jwt(
    request: &VerifiedWalletRequest,
    disclosure: &AuthorizedDisclosure,
) -> FlowResult<Zeroizing<Vec<u8>>> {
    let issuer = public_jwk(&ISSUER_KEY)?;
    let holder = public_jwk(&HOLDER_KEY)?;
    let issued = issue_sd_jwt(
        SdJwtIssuanceInput {
            claims: serde_json::json!({
                "iss": ISSUER, "vct": TYPE, "iat": 10, "exp": 40,
                "cnf": {"jwk": holder}, "age": 21, "nationality": "XZ"
            }),
            issuer_jwk: &issuer,
            issuer_private_key: &ISSUER_KEY,
            policy: SdJwtIssuancePolicy {
                disclosure_strategy: SdJwtDisclosureStrategy::JsonPaths(
                    ["$.age".into(), "$.nationality".into()].into(),
                ),
                decoys: DecoyPolicy::none(),
                issuer_type: SdJwtIssuerType::DigitalCredentialSdJwt,
            },
        },
        &mut SecureRandomSaltSource::new(),
    )
    .map_err(|_| encoding_error())?;
    let paths = disclosure
        .disclosed_scope()
        .attributes
        .iter()
        .map(|attribute| vec![SdJwtClaimPathComponent::Name(attribute.as_str().to_owned())])
        .collect::<Vec<_>>();
    let selected = select_sd_jwt_disclosures_exact_scope(
        &issued.issuer_payload,
        &issued.disclosures,
        &paths,
        SdJwtProcessingPolicy::default(),
    )
    .map_err(|_| encoding_error())?;
    let query = request
        .request()
        .dcql_query
        .credentials
        .first()
        .ok_or_else(encoding_error)?;
    let audience = request
        .request()
        .client_id
        .as_ref()
        .ok_or_else(encoding_error)?
        .to_wire_value();
    let key_binding = build_key_binding_jwt(
        &issued.issuer_signed_jwt,
        selected.as_slice(),
        &KeyBindingJwtBuildOptions {
            holder_jwk: &holder,
            holder_private_key: &HOLDER_KEY,
            audience: &audience,
            nonce: &request.request().nonce,
            issued_at_unix: 12,
        },
    )
    .map_err(|_| encoding_error())?;
    let compact =
        serialize_sd_jwt_kb_compact(&issued.issuer_signed_jwt, selected.as_slice(), &key_binding)
            .map_err(|_| encoding_error())?;
    let response = build_authorization_response(
        request,
        WalletSelectedPresentationSet::new(vec![WalletSelectedPresentation::new(
            query.id.clone(),
            PresentationValue::Compact(compact),
        )]),
        &NoTransactionData,
    )
    .map_err(|_| encoding_error())?;
    let token =
        Zeroizing::new(serde_json::to_string(&response.vp_token).map_err(|_| encoding_error())?);
    let mut body = url::form_urlencoded::Serializer::new(String::new());
    body.append_pair("vp_token", &token);
    if let Some(state) = response.state.as_deref() {
        body.append_pair("state", state);
    }
    Ok(Zeroizing::new(body.finish().into_bytes()))
}

fn verified_sd_jwt_request(state: &str) -> PresentationExecutionResult<VerifiedWalletRequest> {
    verified_with_query(
        state,
        &serde_json::json!({
            "id": "pid", "format": "dc+sd-jwt", "meta": {"vct_values": [TYPE]},
            "claims": [{"id": "age", "path": ["age"]}, {"id": "nationality", "path": ["nationality"]}],
            "claim_sets": [["age"], ["nationality"]]
        }),
    )
}

#[test]
fn signed_sd_jwt_response_excludes_the_unapproved_disclosure() -> PresentationExecutionResult<()> {
    let request = verified_sd_jwt_request("redaction")?;
    let authority = Authority {
        encode_sd_jwt: true,
        ..Authority::default()
    };
    authority.approved.set(true);
    let begin = begin_input(RECORD, "age")?;
    let clock = Clock(Cell::new(time(12)?));
    let fence = fence(1)?;
    let invocation =
        begin_presentation_invocation(&begin, wallet()?, &request, &authority, &fence, &clock)?;
    let approval = reply(invocation.consent_challenge(), Some(0))?;
    let outcome = invocation.continue_and_dispatch(
        &approval,
        &mut Persistence::default(),
        |authorization, endpoint, body, _| {
            assert_eq!(endpoint, ENDPOINT);
            let parameters = || url::form_urlencoded::parse(body);
            assert_eq!(
                parameters()
                    .find_map(|(key, value)| (key == "state").then_some(value))
                    .as_deref(),
                request.request().state.as_deref()
            );
            let token = parameters()
                .find(|(key, _)| key == "vp_token")
                .ok_or_else(refused)?
                .1;
            let token: VpToken = serde_json::from_str(&token).map_err(|_| refused())?;
            let query = request
                .request()
                .dcql_query
                .credentials
                .first()
                .ok_or_else(refused)?;
            let Some([PresentationValue::Compact(compact)]) =
                token.get(&query.id).map(Vec::as_slice)
            else {
                return Err(refused());
            };
            let SdJwtOrKbCompact::SdJwtWithKb(presented) =
                parse_sd_jwt_or_kb_compact(compact).map_err(|_| refused())?
            else {
                return Err(refused());
            };
            let [encoded] = presented.disclosures.as_slice() else {
                return Err(refused());
            };
            let decoded = decode_disclosure(encoded).map_err(|_| refused())?;
            assert!(
                matches!(decoded.kind(), DisclosureKind::ObjectProperty { claim_name, claim_value }
                if claim_name == "age" && claim_value.as_u64() == Some(21))
            );
            Ok(fixture_acceptance(authorization))
        },
    )?;
    assert!(matches!(
        outcome,
        PresentationInvocationDispatch::Accepted(_)
    ));
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn hosted_presentation_denial_and_recovery_never_duplicate_the_signed_post(
) -> PresentationExecutionResult<()> {
    use crate::presentation_execution::{
        ConfirmedPresentation, PendingPresentationInvocation, PresentationAcceptanceLookup,
    };
    use std::net::{Ipv4Addr, TcpListener};
    use std::time::Duration;

    use super::super::http_reconciliation::{encode, replay_peer_for_presentation, HttpLookup};
    use super::{
        Log, PresentationExecutionError, PresentationExecutionErrorReason,
        WalletExecutionAuthorization,
    };

    struct RoutedLookup {
        lookup: HttpLookup,
        loopback_endpoint: String,
    }

    impl PresentationAcceptanceLookup<Zeroizing<Vec<u8>>> for RoutedLookup {
        fn lookup_accepted(
            &mut self,
            endpoint: &str,
            authorization: &WalletExecutionAuthorization,
        ) -> PresentationExecutionResult<Option<ConfirmedPresentation<Zeroizing<Vec<u8>>>>>
        {
            if endpoint != ENDPOINT {
                return Err(refused());
            }
            self.lookup
                .lookup_accepted(&self.loopback_endpoint, authorization)
        }
    }

    let request = verified_sd_jwt_request("hosted")?;
    let input = begin_input(RECORD, "age")?;
    let clock = Clock(Cell::new(time(12)?));
    let authority = Authority {
        encode_sd_jwt: true,
        ..Authority::default()
    };
    let sent = Cell::new(0);

    for decision in [None, Some(0)] {
        let execution_fence = fence(1)?;
        authority.approved.set(decision.is_some());
        let invocation = begin_presentation_invocation(
            &input,
            wallet()?,
            &request,
            &authority,
            &execution_fence,
            &clock,
        )?;
        let response = reply(invocation.consent_challenge(), decision)?;
        let mut claims = Persistence::default();
        authority.withdraw_before_transport.set(true);
        let outcome = invocation.continue_and_dispatch(&response, &mut claims, |_, _, _, _| {
            sent.set(1);
            Err(refused())
        });
        assert!(
            matches!(outcome, Err(error) if error.reason == PresentationExecutionErrorReason::HolderDenied)
        );
        assert_eq!(sent.get(), 0);
        assert_eq!(
            execution_fence.journal.borrow().is_some(),
            decision.is_some()
        );
    }

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|_| refused())?;
    listener.set_nonblocking(true).map_err(|_| refused())?;
    let origin = format!("http://{}", listener.local_addr().map_err(|_| refused())?);
    let loopback_endpoint = format!("{origin}/submit");
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|_| refused())?;
    let execution_fence = fence(1)?;
    authority.approved.set(true);
    authority.withdraw_before_transport.set(false);
    let invocation = begin_presentation_invocation(
        &input,
        wallet()?,
        &request,
        &authority,
        &execution_fence,
        &clock,
    )?;
    let response = reply(invocation.consent_challenge(), Some(0))?;
    let mut claims = Persistence::default();
    let mut peer = None;
    let uncertain =
        PresentationExecutionError::new(PresentationExecutionErrorReason::TransportUncertain);
    let outcome = invocation.continue_and_dispatch(
        &response,
        &mut claims,
        |authorization, endpoint, body, _| {
            assert_eq!(endpoint, ENDPOINT);
            assert_eq!(sent.replace(1), 0);
            peer = Some(replay_peer_for_presentation(listener, authorization, body));
            let response = client
                .post(&loopback_endpoint)
                .header("content-type", "application/x-www-form-urlencoded")
                .header("x-operation-id", encode(authorization.operation_id()))
                .header(
                    "x-input-commitment",
                    encode(authorization.input_commitment()),
                )
                .body(body.to_vec())
                .send();
            assert!(response.is_err(), "fixture must lose the acknowledgement");
            Err(uncertain)
        },
    )?;
    assert!(
        matches!(outcome, PresentationInvocationDispatch::Uncertain(_, error) if error == uncertain)
    );

    let journal = execution_fence.journal.borrow();
    let durable_record = journal.as_deref().ok_or_else(refused)?;
    let restored = PendingPresentationInvocation::restore_from_journal(
        &wallet()?,
        &super::OPERATION_ID,
        durable_record,
    )?;
    let mut lookup = RoutedLookup {
        lookup: HttpLookup::for_test_peer(client, origin)?,
        loopback_endpoint,
    };
    let mut audit = Log {
        entry: None,
        lose_response: false,
        reject: false,
    };
    assert!(restored
        .reconcile(&mut lookup, &execution_fence, &mut audit)?
        .is_some());
    peer.ok_or_else(refused)?.join().map_err(|_| refused())??;
    assert!(execution_fence.completed.get());
    assert_eq!(sent.get(), 1);
    assert!(audit.entry.is_some());
    Ok(())
}
