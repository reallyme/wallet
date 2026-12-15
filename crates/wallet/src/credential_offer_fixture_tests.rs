// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Protocol fixtures using validated issuance state transitions.

use openid4vci_proto::generated::proto::reallyme::openid4vci::v1 as vci;
use openid4vci_types::{
    CredentialConfiguration, CredentialEnvelope, CredentialOffer, CredentialPayload,
    CredentialRequest, CredentialResponse, IssuerMetadata, Proofs,
};
use reallyme_openid4vci_wallet::{CredentialOfferGrantType, WalletCredentialRequest};
use reallyme_wallet_attestation::{
    verify_wallet_unit_attestation, AttestationResult, UnverifiedWalletUnitAttestation,
    VerifiedWalletKeyThumbprint, WalletUnitAttestation, WalletUnitAttestationVerifier,
};
use reallyme_wallet_flows::{
    bind_openid4vci_authorization_code_token, bind_openid4vci_wallet_unit_attestation,
    prepare_openid4vci_credential_request, record_openid4vci_authorized, start_openid4vci_issuance,
    submit_openid4vci_credential_request, CredentialProofBinding, CredentialRequestProofBinding,
    CredentialRequestProofVerifier, FlowError, FlowErrorReason, FlowResult,
    IssuanceConsentDecision, IssuanceConsentProvider, IssuanceConsentRequest,
    IssuedCredentialVerifier, OpenId4VciAccessTokenHandle, OpenId4VciCredentialRequester,
    OpenId4VciIssuanceSession,
};
use reallyme_wallet_keystore::KeyAttestationEvidence;
use reallyme_wallet_storage::{CredentialOfferAttempt, OperationRequestDigest};
use reallyme_wallet_types::{
    CredentialFormat, CredentialRecord, CredentialStatus, EncryptedRecord, EncryptedRecordHeader,
    IssuerId, KeyHandleId, NonEmptyIdentifier, SignedCredentialIssuer, StorageEncryptionAlgorithm,
    UnixTimestamp,
};

use super::super::{
    pb, CredentialOfferEffectFence, CredentialOfferError, CredentialOfferProtocol,
    CredentialOfferResult,
};

pub(super) const WALLET: &str = "offer-wallet";
pub(super) const HOLDER: &str = "credential-holder";
pub(super) const ISSUER: &str = "https://issuer.example";
pub(super) const OFFER_URI: &str = "https://issuer.example/offer";
const RESPONSE: &str = "issuer-credential-fixture";
const WALLET_KEY: &str = "wallet-attestation-key";
const CONFIGURATION: &str = "pid";

#[derive(Default)]
pub(super) struct Protocol {
    pub resolves: u32,
    pub consents: u32,
    pub dispatches: u32,
    pub reconciles: u32,
    pub reject: bool,
    pub lose_response: bool,
    pub withhold_reconciliation: bool,
    recovered: Option<OpenId4VciIssuanceSession>,
}

impl IssuanceConsentProvider for Protocol {
    fn capture_issuance_consent(
        &mut self,
        request: IssuanceConsentRequest<'_>,
    ) -> FlowResult<IssuanceConsentDecision> {
        assert_eq!(request.credential_issuer(), ISSUER);
        assert_eq!(request.credential_configuration_ids(), [CONFIGURATION]);
        self.consents += 1;
        Ok(if self.reject {
            IssuanceConsentDecision::Rejected
        } else {
            IssuanceConsentDecision::Approved
        })
    }
}

impl CredentialOfferProtocol for Protocol {
    fn resolve(
        &mut self,
        request: &pb::AcceptCredentialOfferRequest,
    ) -> CredentialOfferResult<OpenId4VciIssuanceSession> {
        self.resolves += 1;
        let payload = request
            .offer
            .as_option()
            .and_then(|offer| offer.payload.as_ref());
        assert!(
            matches!(payload, Some(vci::credential_offer_uri::Payload::CredentialOfferUri(uri)) if uri.as_str() == OFFER_URI)
        );
        Ok(session()?)
    }

    fn dispatch(
        &mut self,
        _attempt: &CredentialOfferAttempt,
        approved: OpenId4VciIssuanceSession,
        check_authority: &CredentialOfferEffectFence<'_>,
    ) -> CredentialOfferResult<OpenId4VciIssuanceSession> {
        let permit = check_authority()?;
        self.dispatches += 1;
        let response = issue(approved, permit.now()?)?;
        self.recovered = Some(response.clone());
        if self.lose_response {
            return Err(CredentialOfferError::uncertain());
        }
        Ok(response)
    }

    fn reconcile(
        &mut self,
        _attempt: &CredentialOfferAttempt,
        _resolved_offer: &OperationRequestDigest,
        check_authority: &CredentialOfferEffectFence<'_>,
    ) -> CredentialOfferResult<Option<OpenId4VciIssuanceSession>> {
        let _permit = check_authority()?;
        self.reconciles += 1;
        if self.withhold_reconciliation {
            return Ok(None);
        }
        Ok(self.recovered.clone())
    }
}

impl IssuedCredentialVerifier for Protocol {
    fn verify_issued_credential(
        &self,
        envelope: &CredentialEnvelope,
        issuer: &IssuerId,
        holder_keys: &[KeyHandleId],
        received_at: UnixTimestamp,
    ) -> FlowResult<CredentialRecord> {
        assert!(
            matches!(&envelope.credential, CredentialPayload::Compact(value) if value == RESPONSE)
        );
        assert_eq!(issuer.as_str(), ISSUER);
        let [holder] = holder_keys else {
            return Err(invalid());
        };
        let encrypted = EncryptedRecord {
            header: EncryptedRecordHeader {
                schema_version: 1,
                key_handle_id: KeyHandleId::try_from(WALLET_KEY).map_err(|_| invalid())?,
                algorithm: StorageEncryptionAlgorithm::Aes256GcmSiv,
                created_at: received_at,
            },
            nonce: vec![1; 12],
            aad: vec![2],
            ciphertext: vec![3; 16],
        };
        Ok(CredentialRecord::new(
            NonEmptyIdentifier::try_from("issued-record").map_err(|_| invalid())?,
            issuer.clone(),
            Some(SignedCredentialIssuer::new(ISSUER.to_owned()).map_err(|_| invalid())?),
            Some(holder.clone()),
            None,
            CredentialFormat::SdJwtVc,
            CredentialStatus::Active,
            received_at,
            encrypted,
        ))
    }
}

fn session() -> FlowResult<OpenId4VciIssuanceSession> {
    let mut configuration =
        CredentialConfiguration::new(openid4vci_types::CredentialFormat::SdJwtVc);
    configuration.vct = Some("urn:example:pid".to_owned());
    let metadata = IssuerMetadata::builder(
        ISSUER.to_owned(),
        "https://issuer.example/credential".to_owned(),
    )
    .credential_configuration(CONFIGURATION.to_owned(), configuration)
    .build()
    .map_err(|_| invalid())?;
    let offer = CredentialOffer::authorization_code(
        ISSUER.to_owned(),
        vec![CONFIGURATION.to_owned()],
        None,
    )
    .map_err(|_| invalid())?;
    start_openid4vci_issuance(
        offer,
        &metadata,
        CredentialOfferGrantType::AuthorizationCode,
        ISSUER.to_owned(),
    )
}

fn issue(
    approved: OpenId4VciIssuanceSession,
    now: UnixTimestamp,
) -> FlowResult<OpenId4VciIssuanceSession> {
    let session = bind_openid4vci_wallet_unit_attestation(approved, attestation(now)?, now)?;
    let session = record_openid4vci_authorized(session)?;
    let token = OpenId4VciAccessTokenHandle::from_transport(
        NonEmptyIdentifier::try_from("fixture-token").map_err(|_| invalid())?,
    );
    let (session, token) = bind_openid4vci_authorization_code_token(&session, token)?;
    let request = prepare_openid4vci_credential_request(
        &session,
        CONFIGURATION.to_owned(),
        Some(Proofs {
            jwt: vec!["fixture-proof".to_owned()],
            di_vp: Vec::new(),
            attestation: Vec::new(),
        }),
        None,
        None,
    )?;
    submit_openid4vci_credential_request(
        &session,
        &token,
        &request,
        now,
        &ProofVerifier(now),
        &mut Issuer,
    )
}

struct AttestationVerifier;
impl WalletUnitAttestationVerifier for AttestationVerifier {
    fn verify_wallet_unit_attestation(
        &self,
        _attestation: &UnverifiedWalletUnitAttestation,
        _now: UnixTimestamp,
    ) -> AttestationResult<VerifiedWalletKeyThumbprint> {
        VerifiedWalletKeyThumbprint::new([1; 32])
    }
}

fn attestation(now: UnixTimestamp) -> FlowResult<WalletUnitAttestation> {
    let expiry = now.as_seconds().checked_add(100).ok_or_else(invalid)?;
    let attestation = UnverifiedWalletUnitAttestation::new(
        NonEmptyIdentifier::try_from("fixture-attestation").map_err(|_| invalid())?,
        KeyAttestationEvidence {
            key_handle_id: KeyHandleId::try_from(WALLET_KEY).map_err(|_| invalid())?,
            evidence: vec![1, 2, 3],
            issued_at: now,
            challenge: [7; 32],
        },
        UnixTimestamp::from_seconds(expiry).map_err(|_| invalid())?,
        vec![9, 8, 7],
    )
    .map_err(|_| invalid())?;
    verify_wallet_unit_attestation(attestation, &AttestationVerifier, now).map_err(|_| invalid())
}

struct ProofVerifier(UnixTimestamp);
impl CredentialRequestProofVerifier for ProofVerifier {
    fn verify_credential_request_proof(
        &self,
        request: &CredentialRequest,
    ) -> FlowResult<CredentialRequestProofBinding> {
        assert!(request
            .proofs
            .as_ref()
            .is_some_and(|proofs| proofs.jwt == ["fixture-proof"]));
        Ok(CredentialRequestProofBinding {
            proofs: vec![CredentialProofBinding {
                nonce_digest: None,
                audience: ISSUER.to_owned(),
                holder_key_handle_id: KeyHandleId::try_from(HOLDER).map_err(|_| invalid())?,
                issued_at: self.0,
            }],
            wallet_unit_key_handle_id: KeyHandleId::try_from(WALLET_KEY).map_err(|_| invalid())?,
        })
    }
}

struct Issuer;
impl OpenId4VciCredentialRequester for Issuer {
    fn submit_credential_request(
        &mut self,
        _token_handle: &OpenId4VciAccessTokenHandle,
        _request: &WalletCredentialRequest,
    ) -> FlowResult<CredentialResponse> {
        CredentialResponse::immediate(
            vec![CredentialEnvelope {
                credential: CredentialPayload::Compact(RESPONSE.to_owned()),
            }],
            None,
        )
        .map_err(|_| invalid())
    }
}

fn invalid() -> FlowError {
    FlowError::new(FlowErrorReason::InvalidOpenId4VciState)
}
