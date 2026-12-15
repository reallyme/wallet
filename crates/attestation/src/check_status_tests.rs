// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use core::cell::Cell;

use reallyme_codec::{base64::bytes_to_base64, base64url::base64url_to_bytes};
use reallyme_credential_status::{
    build_token_status_list_payload, TokenStatusBits, TokenStatusListClaims,
    TokenStatusListInvalidReason, STATUS_LIST_JWT_TYPE,
};
use reallyme_crypto::{
    jwk::{p256_public_key_to_jwk, Jwk, JwkOptions},
    p256::{
        compressed_public_key_from_private_key, p256_ecdsa_der_to_jose_signature,
        p256_ecdsa_jose_signature_to_der, public_key_from_spki_der, sign_p256_der_prehash,
        verify_p256_der_prehash,
    },
};
use reallyme_openid_oauth::{
    jwt::sign_compact_jwt, CompactJwt, JwtSigner, OauthError, WalletAttestationTrustEvidence,
};
use reallyme_revocation::{StatusCheckError, StatusChecker};
use reallyme_ssi_proto::generated::{
    legacy_oauth::{
        LegacyClientAttestationBindingClaims, LegacyClientAttestationConfirmation,
        LegacyClientAttestationHeader, LegacyClientAttestationTemporalClaims,
        LegacyClientInstanceStatus, LegacyClientInstanceStatusClaims,
        LegacyClientInstanceStatusList, LegacyClientInstanceStatusReference,
    },
    legacy_token_status::TokenStatusX5cProtectedHeader,
};
use reallyme_trust_core::{
    evaluate_trust_decision, CertificateStatusPolicy, DirectTrustEntry, SignatureVerifier,
    SignatureVerifyError, StatusRequirement, TrustConfig, TrustEvaluationContext, TrustPolicyId,
    TrustPurpose, TrustSourceEvidence,
};
use reallyme_trust_x509::{
    BasicConstraints, CertificateProfile, KeyUsage, PublicKeyProfile, SignatureAlgorithm,
    X509Certificate, X509Chain, X509Policy,
};
use time::OffsetDateTime;

use super::{
    check_wallet_attestation_status, AuthenticateWalletAttestationStatusReferenceRequest,
    AuthenticatedWalletAttestationStatusReference, Reason, TokenStatusListError,
    TokenStatusListFreshnessPolicy, TokenStatusValue, WalletAttestationStatusError,
    WalletAttestationStatusErrorReason as Error, WalletAttestationStatusPublicationSource,
    WalletAttestationStatusResult, WalletAttestationStatusVerifier, MAX_COMPACT_JWS_BYTES,
};
use zeroize::Zeroizing;

const NOW: i64 = 1_800_000_100;
const JWT_EXPIRY: i64 = 1_800_000_099;
const MAINTENANCE_EXPIRY: i64 = 1_800_001_000;
const CURRENT_LIST_ISSUED_AT: u64 = 1_800_000_090;
const STALE_LIST_ISSUED_AT: u64 = 1_800_000_080;
const TRUST_SOURCE: [u8; 32] = [7; 32];
const LIST_SIGNER: u8 = 2;
const WIA_SIGNER: u8 = 1;
const INSTANCE_KEY: u8 = 3;
const URI: &str = "https://wallet-provider.example/publication";
const STATUS_LEAF_DER: &[u8] = &[0x30, 0x01, 0x00];
const WIA_SIGNER_SPKI: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li_hp_m47n60p8D54WK84zV2sxXs7LtkBoN79R9Q";
const FRESHNESS: TokenStatusListFreshnessPolicy =
    TokenStatusListFreshnessPolicy { max_age_secs: 20 };

#[path = "export_status_fixtures_test.rs"]
mod export_status_fixtures;

#[test]
fn reads_the_exact_signed_index_after_technical_expiry() {
    let request = request(1);
    for (entry, expected) in [
        (0, TokenStatusValue::Valid),
        (1, TokenStatusValue::Invalid),
        (2, TokenStatusValue::Suspended),
    ] {
        let source = Publication::new(URI, CURRENT_LIST_ISSUED_AT, entry);
        assert_eq!(
            check_wallet_attestation_status(&request, &WiaVerifier, &source, FRESHNESS),
            Ok(expected)
        );
        assert_eq!(source.reads.get(), 1);
        assert_eq!(source.signer_checks.get(), 1);
    }
}

#[test]
fn rejects_stale_publication_and_a_signed_substitute_uri() {
    let request = request(1);
    for (uri, issued_at, expected) in [
        (URI, STALE_LIST_ISSUED_AT, TokenStatusListError::Expired),
        (
            "https://wallet-provider.example/other-list",
            CURRENT_LIST_ISSUED_AT,
            TokenStatusListError::SubjectMismatch,
        ),
    ] {
        let source = Publication::new(uri, issued_at, 0);
        assert_eq!(
            check_wallet_attestation_status(&request, &WiaVerifier, &source, FRESHNESS)
                .map_err(WalletAttestationStatusError::reason),
            Err(Error::PublicationRejected(expected))
        );
        assert_eq!(source.signer_checks.get(), 1);
    }
}

#[test]
fn denies_wrong_provider_and_expired_maintenance_before_publication_io() {
    let source = Publication::new(URI, CURRENT_LIST_ISSUED_AT, 0);
    for (request, reason) in [
        (
            request(1).with_expected_trust_source_id(vec![8; 32]),
            Reason::WalletAttestationStatusProviderMismatch,
        ),
        (
            request(1).with_evaluated_at_unix(MAINTENANCE_EXPIRY),
            Reason::WalletAttestationStatusMaintenanceExpired,
        ),
    ] {
        assert_eq!(
            check_wallet_attestation_status(&request, &WiaVerifier, &source, FRESHNESS)
                .map_err(WalletAttestationStatusError::reason),
            Err(Error::ReferenceRejected(reason))
        );
    }
    assert_eq!(source.reads.get(), 0);
    assert_eq!(source.signer_checks.get(), 0);
}

#[test]
fn rejects_untrusted_list_signer_and_out_of_bounds_signed_index() {
    let mut source = Publication::new(URI, CURRENT_LIST_ISSUED_AT, 0);
    source.trust_signer = false;
    assert_eq!(
        check_wallet_attestation_status(&request(1), &WiaVerifier, &source, FRESHNESS)
            .map_err(WalletAttestationStatusError::reason),
        Err(Error::PublicationRejected(
            TokenStatusListError::CertificatePathRejected
        ))
    );
    source.trust_signer = true;
    assert_eq!(
        check_wallet_attestation_status(&request(65_536), &WiaVerifier, &source, FRESHNESS)
            .map_err(WalletAttestationStatusError::reason),
        Err(Error::PublicationRejected(
            TokenStatusListError::InvalidInput(TokenStatusListInvalidReason::InvalidIndex,)
        ))
    );
}

#[test]
fn rejects_oversized_publication_before_resolving_its_signer() {
    let mut source = Publication::new(URI, CURRENT_LIST_ISSUED_AT, 0);
    let oversized = MAX_COMPACT_JWS_BYTES
        .checked_add(1)
        .expect("publication bound");
    source.token.resize(oversized, b'A');
    assert_eq!(
        check_wallet_attestation_status(&request(1), &WiaVerifier, &source, FRESHNESS)
            .map_err(WalletAttestationStatusError::reason),
        Err(Error::InvalidPublication)
    );
    assert_eq!(source.reads.get(), 1);
    assert_eq!(source.signer_checks.get(), 0);
}

#[test]
fn rejects_a_publication_signed_with_the_wia_key() {
    let source = Publication::with_signer(URI, CURRENT_LIST_ISSUED_AT, 0, WIA_SIGNER);
    let result = check_wallet_attestation_status(&request(1), &WiaVerifier, &source, FRESHNESS);
    assert!(matches!(
        result.map_err(WalletAttestationStatusError::reason),
        Err(Error::PublicationRejected(TokenStatusListError::Upstream(
            _
        )))
    ));
    assert_eq!(source.signer_checks.get(), 1);
}

struct Publication {
    token: Zeroizing<Vec<u8>>,
    reads: Cell<u32>,
    signer_checks: Cell<u32>,
    trust_signer: bool,
}

impl Publication {
    fn new(uri: &str, issued_at: u64, entry: u8) -> Self {
        Self::with_signer(uri, issued_at, entry, LIST_SIGNER)
    }

    fn with_signer(uri: &str, issued_at: u64, entry: u8, signer: u8) -> Self {
        let header = TokenStatusX5cProtectedHeader {
            alg: "ES256".into(),
            typ: STATUS_LIST_JWT_TYPE.into(),
            x5c: vec![bytes_to_base64(STATUS_LEAF_DER).into()].into(),
        };
        let claims = TokenStatusListClaims {
            profile: Default::default(),
            sub: uri.into(),
            iat: issued_at,
            exp: None,
            ttl: None,
            status_list: build_token_status_list_payload(
                &[1, entry, 2],
                TokenStatusBits::Two,
                None,
            )
            .expect("status list payload"),
        };
        let jwt = sign_compact_jwt(&header, &claims, &Signer(signer)).expect("signed publication");
        Self {
            token: Zeroizing::new(jwt.as_str().as_bytes().to_vec()),
            reads: Cell::new(0),
            signer_checks: Cell::new(0),
            trust_signer: true,
        }
    }
}

impl WalletAttestationStatusPublicationSource for Publication {
    fn read_token_status_list(
        &self,
        reference: &AuthenticatedWalletAttestationStatusReference,
        maximum_bytes: usize,
    ) -> WalletAttestationStatusResult<Zeroizing<Vec<u8>>> {
        assert_eq!(maximum_bytes, MAX_COMPACT_JWS_BYTES);
        assert_eq!(reference.status().uri(), URI);
        assert_eq!(reference.evaluated_at_unix(), NOW);
        assert_eq!(
            reference
                .trust_evidence()
                .decision_evidence()
                .source
                .map(|source| source.source_id),
            Some(TRUST_SOURCE)
        );
        self.reads
            .set(self.reads.get().checked_add(1).expect("read count"));
        Ok(self.token.clone())
    }

    fn verify_token_status_list_signer(
        &self,
        reference: &AuthenticatedWalletAttestationStatusReference,
        chain: &[Vec<u8>],
    ) -> Option<Zeroizing<Vec<u8>>> {
        self.signer_checks.set(
            self.signer_checks
                .get()
                .checked_add(1)
                .expect("signer count"),
        );
        assert_eq!(reference.evaluated_at_unix(), NOW);
        assert_eq!(chain, [STATUS_LEAF_DER.to_vec()]);
        self.trust_signer.then(|| {
            Zeroizing::new(
                compressed_public_key_from_private_key(&scalar(LIST_SIGNER))
                    .expect("status signer public key")
                    .to_vec(),
            )
        })
    }
}

fn request(index: u64) -> AuthenticateWalletAttestationStatusReferenceRequest {
    let key = compressed_public_key_from_private_key(&scalar(INSTANCE_KEY)).expect("instance key");
    let jwk = Jwk::Ec(p256_public_key_to_jwk(&key, JwkOptions::default()).expect("instance JWK"));
    let jwk =
        serde_json::from_value(serde_json::to_value(&jwk).expect("encode JWK")).expect("read JWK");
    let binding = LegacyClientAttestationBindingClaims {
        sub: "wallet-instance".into(),
        cnf: LegacyClientAttestationConfirmation {
            jwk: Some(jwk).into(),
        }
        .into(),
    };
    let times = LegacyClientAttestationTemporalClaims {
        exp: JWT_EXPIRY,
        iat: Some(JWT_EXPIRY - 60),
    };
    let reference = LegacyClientInstanceStatusClaims {
        client_status: LegacyClientInstanceStatus {
            exp: MAINTENANCE_EXPIRY,
            status: LegacyClientInstanceStatusReference {
                status_list: LegacyClientInstanceStatusList {
                    idx: index,
                    uri: URI.into(),
                }
                .into(),
            }
            .into(),
        }
        .into(),
    };
    // SSI owns the wire fields in three generated projections. Reject overlap
    // so a newer projection cannot silently overwrite a signed fixture claim.
    let mut claims = serde_json::Map::new();
    for projection in [
        serde_json::to_value(binding),
        serde_json::to_value(times),
        serde_json::to_value(reference),
    ] {
        let fields = projection
            .expect("encode generated WIA claims")
            .as_object_mut()
            .map(core::mem::take)
            .expect("WIA claim object");
        for (key, value) in fields {
            assert!(claims.insert(key, value).is_none());
        }
    }
    let header = LegacyClientAttestationHeader::default()
        .with_alg("ES256")
        .with_typ("oauth-client-attestation+jwt");
    // The legacy projection admits absent fields on read. JOSE requires those
    // protected members to be omitted, rather than serialized as JSON null.
    let mut header = serde_json::to_value(&header).expect("encode WIA header");
    header
        .as_object_mut()
        .expect("WIA header object")
        .retain(|_, value| !value.is_null());
    let jwt = sign_compact_jwt(&header, &claims, &Signer(WIA_SIGNER)).expect("signed WIA");
    AuthenticateWalletAttestationStatusReferenceRequest::default()
        .with_compact_client_attestation(jwt.as_str().as_bytes().to_vec())
        .with_expected_trust_source_id(TRUST_SOURCE.to_vec())
        .with_expected_signer_spki_sha256(crypto_sha2_256::digest(&wia_spki()).as_bytes().to_vec())
        .with_evaluated_at_unix(NOW)
        .with_max_trust_evidence_age_seconds(30)
}

struct Signer(u8);

impl JwtSigner for Signer {
    fn algorithm(&self) -> &str {
        "ES256"
    }

    fn sign(&self, input: &[u8]) -> Result<Vec<u8>, OauthError> {
        let failed = || OauthError::new(Reason::SigningFailed);
        let der = Zeroizing::new(
            sign_p256_der_prehash(scalar(self.0).as_ref(), input).map_err(|_| failed())?,
        );
        p256_ecdsa_der_to_jose_signature(&der)
            .map(|signature| signature.to_vec())
            .map_err(|_| failed())
    }
}

fn scalar(value: u8) -> Zeroizing<[u8; 32]> {
    let mut scalar = Zeroizing::new([0; 32]);
    *scalar.last_mut().expect("fixture scalar has a final byte") = value;
    scalar
}

fn wia_spki() -> Vec<u8> {
    base64url_to_bytes(WIA_SIGNER_SPKI).expect("fixture signer SPKI")
}

struct WiaVerifier;

impl WalletAttestationStatusVerifier for WiaVerifier {
    fn verify_wallet_attestation_for_status(
        &self,
        jwt: &CompactJwt,
        now: i64,
    ) -> Result<WalletAttestationTrustEvidence, OauthError> {
        let failed = || OauthError::new(Reason::VerificationFailed);
        let (signed, signature) = jwt.signing_parts()?;
        let signature = Zeroizing::new(base64url_to_bytes(signature).map_err(|_| failed())?);
        let der = p256_ecdsa_jose_signature_to_der(&signature).map_err(|_| failed())?;
        let spki = wia_spki();
        let key = public_key_from_spki_der(&spki).map_err(|_| failed())?;
        verify_p256_der_prehash(&der, signed.as_bytes(), &key).map_err(|_| failed())?;
        let evaluated_at = OffsetDateTime::from_unix_timestamp(now).map_err(|_| failed())?;
        let decision = trusted_wia_signer(&spki, evaluated_at);
        WalletAttestationTrustEvidence::from_trust_decision(&decision, jwt, &spki)
    }
}

struct FixtureCertificateServices;

impl SignatureVerifier for FixtureCertificateServices {
    fn verify_chain(
        &self,
        _chain: &X509Chain,
        _now: OffsetDateTime,
    ) -> Result<(), SignatureVerifyError> {
        Ok(())
    }
}

impl StatusChecker for FixtureCertificateServices {
    fn check(
        &self,
        _certificate: &X509Certificate,
        _now_unix: u64,
    ) -> Result<(), StatusCheckError> {
        Ok(())
    }
}

// CertificateProfile wipes its fields on drop, so struct updates cannot move
// fields out of the default value.
#[allow(clippy::field_reassign_with_default)]
fn trusted_wia_signer(spki: &[u8], now: OffsetDateTime) -> reallyme_trust_core::TrustDecision {
    let mut profile = CertificateProfile::default();
    profile.public_key = PublicKeyProfile::Ec {
        bits: 256,
        curve: None,
    };
    profile.signature_algorithm = SignatureAlgorithm::EcdsaSha256;
    let signer = X509Certificate {
        der: vec![0x30, 0x00],
        subject: "CN=Fixture wallet provider".into(),
        issuer: "CN=Fixture trust anchor".into(),
        subject_der: b"CN=Fixture wallet provider".to_vec(),
        issuer_der: b"CN=Fixture trust anchor".to_vec(),
        serial: vec![1],
        not_before: OffsetDateTime::UNIX_EPOCH,
        not_after: OffsetDateTime::from_unix_timestamp(1_800_002_000).expect("fixture validity"),
        spki_der: spki.to_vec(),
        signature_algorithm_oid: "1.2.840.10045.4.3.2".into(),
        basic_constraints: Some(BasicConstraints {
            ca: false,
            path_len_constraint: None,
        }),
        key_usage: Some(KeyUsage {
            digital_signature: true,
            content_commitment: false,
            key_encipherment: false,
            data_encipherment: false,
            key_agreement: false,
            key_cert_sign: false,
            crl_sign: false,
            encipher_only: false,
            decipher_only: false,
        }),
        extended_key_usage: None,
        subject_key_identifier: None,
        authority_key_identifier: None,
        san_dns: Vec::new(),
        san_ip: Vec::new(),
        certificate_policies: Vec::new(),
        qc_statements: Default::default(),
        profile,
    };
    let purpose = TrustPurpose::WalletAttestationIssuer;
    let policy_id = TrustPolicyId::WalletAttestationIssuerV1;
    let source = TrustSourceEvidence {
        source_id: TRUST_SOURCE,
        snapshot_id: [8; 32],
    };
    let config = TrustConfig {
        trust_roots: Vec::new(),
        direct_trust: vec![DirectTrustEntry {
            certificate: signer.clone(),
            purpose,
            policy_id,
            source,
        }],
        now,
        policy: X509Policy {
            require_v3: true,
            reject_unknown_critical_extensions: true,
            require_leaf_not_ca: true,
            require_intermediate_ca: true,
            ..Default::default()
        },
        link_policy: Default::default(),
        evaluation: TrustEvaluationContext {
            purpose,
            policy_id,
            source: Some(source),
            status_policy: CertificateStatusPolicy {
                leaf: StatusRequirement::Required,
                intermediates: StatusRequirement::Required,
                trust_anchor: StatusRequirement::Exempt,
            },
        },
    };
    evaluate_trust_decision(
        &[signer],
        &config,
        &FixtureCertificateServices,
        Some(&FixtureCertificateServices),
    )
    .expect("trusted fixture signer")
}
