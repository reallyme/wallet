// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#[test]
fn issuer_metadata_profile_enforces_etsi_registrar_structure() -> Result<(), TestError> {
    let mut metadata = issuer_metadata()?;
    assert_eq!(
        validate_issuer_metadata_profile(&metadata, OpenId4VciIssuerMetadataProfile::OpenId4Vci,),
        Ok(())
    );
    assert!(matches!(
        validate_issuer_metadata_profile(
            &metadata,
            OpenId4VciIssuerMetadataProfile::EtsiTs119472Part3,
        ),
        Err(error) if error.reason == FlowErrorReason::InvalidIssuerMetadataProfile
    ));

    metadata.issuer_info = Some(vec![IssuerInformation {
        format: "registrar_dataset".to_owned(),
        data: json!({
            "identifier": {
                "type": "http://data.europa.eu/eudi/id/LEI",
                "identifier": "registered-provider-identifier"
            },
            "srvDescription": [{"lang": "en", "content": "Attestation issuance"}],
            "registryURI": "https://registrar.example/provider",
            "providesAttestations": []
        }),
    }]);
    assert_eq!(
        validate_issuer_metadata_profile(
            &metadata,
            OpenId4VciIssuerMetadataProfile::EtsiTs119472Part3,
        ),
        Ok(())
    );
    assert!(matches!(
        validate_issuer_metadata_profile(
            &metadata,
            OpenId4VciIssuerMetadataProfile::EuEtsiTs119472Part3,
        ),
        Err(error) if error.reason == FlowErrorReason::InvalidIssuerMetadataProfile
    ));

    metadata
        .issuer_info
        .as_mut()
        .ok_or(TestError::MissingCredentialRequest)?
        .push(IssuerInformation {
            format: "registration_cert".to_owned(),
            data: json!("opaque-profile-defined-registration-certificate"),
        });
    assert_eq!(
        validate_issuer_metadata_profile(
            &metadata,
            OpenId4VciIssuerMetadataProfile::EuEtsiTs119472Part3,
        ),
        Ok(())
    );
    Ok(())
}

fn verified_etsi_metadata(
    signer_trust_purpose: SignedMetadataSignerTrustPurpose,
) -> Result<VerifiedSignedIssuerMetadata, TestError> {
    verified_registration_metadata(signer_trust_purpose, false)
}

fn verified_registration_metadata(
    signer_trust_purpose: SignedMetadataSignerTrustPurpose,
    include_eu_certificate: bool,
) -> Result<VerifiedSignedIssuerMetadata, TestError> {
    let header = json!({
        "alg": "ES256",
        "typ": "openidvci-issuer-metadata+jwt",
        "x5c": ["bGVhZi1hY2Nlc3MtY2VydGlmaWNhdGU="]
    });
    let mut claims = json!({
        "sub": "https://issuer.example",
        "iat": 1_700_000_000,
        "exp": 1_700_001_000,
        "credential_issuer": "https://issuer.example",
        "credential_endpoint": "https://issuer.example/credential",
        "issuer_info": [{
            "format": "registrar_dataset",
            "data": {
                "identifier": {
                    "type": "https://example.com/id",
                    "identifier": "issuer-1"
                },
                "srvDescription": [{"lang": "en", "content": "PID issuance"}],
                "registryURI": "https://registrar.example/issuer-1",
                "providesAttestations": []
            }
        }],
        "credential_configurations_supported": {
            "pid": {"format": "dc+sd-jwt", "vct": "https://example.com/pid"}
        }
    });
    if include_eu_certificate {
        claims["issuer_info"] = json!([{
            "format": "registration_cert",
            "data": "signed-provider-registration-fixture"
        }]);
    }
    let encoded_header =
        bytes_to_base64url(&serde_json::to_vec(&header).map_err(|_| TestError::Serde)?);
    let encoded_claims =
        bytes_to_base64url(&serde_json::to_vec(&claims).map_err(|_| TestError::Serde)?);
    let jwt = SignedIssuerMetadataJwt::new(format!("{encoded_header}.{encoded_claims}.AA"))?;
    verify_signed_issuer_metadata(
        &jwt,
        &SignedIssuerMetadataValidationContext {
            expected_credential_issuer: "https://issuer.example".to_owned(),
            current_time: 1_700_000_100,
            max_age_seconds: 300,
            allowed_clock_skew_seconds: 0,
            accepted_algorithms: vec![SignedMetadataAlgorithm::Es256],
            required_signer_trust_purpose: signer_trust_purpose,
        },
        &SignedMetadataTestVerifier {
            signer_trust_purpose,
        },
    )
    .map_err(TestError::from)
}

#[test]
fn etsi_profile_requires_access_certificate_trust_evidence() -> Result<(), TestError> {
    let generic =
        verified_etsi_metadata(SignedMetadataSignerTrustPurpose::CredentialIssuerMetadataSigner)?;
    let result = start_openid4vci_issuance_with_verified_metadata_profile(
        offer()?,
        &generic,
        OpenId4VciIssuerMetadataProfile::EtsiTs119472Part3,
        CredentialOfferGrantType::AuthorizationCode,
        "https://issuer.example".to_owned(),
        ReuseMethodSet::new(ReuseMethodSet::ONCE_ONLY)
            .map_err(|_| TestError::MissingCredentialRequest)?,
    );
    assert!(matches!(
        result,
        Err(error) if error.reason == FlowErrorReason::InvalidIssuerMetadataProfile
    ));

    let access_certificate = verified_etsi_metadata(
        SignedMetadataSignerTrustPurpose::WalletRelyingPartyAccessCertificate,
    )?;
    let session = start_openid4vci_issuance_with_verified_metadata_profile(
        offer()?,
        &access_certificate,
        OpenId4VciIssuerMetadataProfile::EtsiTs119472Part3,
        CredentialOfferGrantType::AuthorizationCode,
        "https://issuer.example".to_owned(),
        ReuseMethodSet::new(ReuseMethodSet::ONCE_ONLY)
            .map_err(|_| TestError::MissingCredentialRequest)?,
    )?;
    assert_eq!(
        session.issuer_metadata_profile(),
        OpenId4VciIssuerMetadataProfile::EtsiTs119472Part3
    );
    Ok(())
}

#[test]
fn selected_reuse_policy_retains_reissuance_thresholds() -> Result<(), TestError> {
    let mut metadata = issuer_metadata()?;
    let configuration = metadata
        .credential_configurations_supported
        .get_mut("pid")
        .ok_or(TestError::MissingCredentialRequest)?;
    configuration.credential_metadata = Some(json!({
        "credential_reuse_policy": {
            "id": "arf_annex_ii",
            "options": [{
                "details": ["once_only"],
                "batch_size": 4,
                "reissue_trigger_unused": 1
            }]
        }
    }));
    let offer = CredentialOffer::authorization_code(
        "https://issuer.example".to_owned(),
        vec!["pid".to_owned()],
        None,
    )?;
    let capabilities = ReuseMethodSet::new(ReuseMethodSet::ONCE_ONLY)
        .map_err(|_| TestError::MissingCredentialRequest)?;

    let session = start_openid4vci_issuance_with_reuse_capabilities(
        offer,
        &metadata,
        CredentialOfferGrantType::AuthorizationCode,
        "https://issuer.example".to_owned(),
        capabilities,
    )?;

    assert_eq!(session.credential_reuse_policies().len(), 1);
    assert_eq!(
        session.credential_reuse_policies()[0].method(),
        CredentialReuseMethod::OnceOnly
    );
    assert_eq!(session.credential_reuse_policies()[0].batch_size(), Some(4));
    assert_eq!(
        session.credential_reuse_policies()[0].reissue_trigger_unused(),
        Some(1)
    );
    Ok(())
}

#[test]
fn eu_issuance_requires_registration_trust_for_the_selected_configuration() -> Result<(), TestError>
{
    struct TrustAdapter(bool);
    impl crate::EuIssuerRegistrationVerifier for TrustAdapter {
        fn verify_registered_issuance(
            &self,
            metadata: &VerifiedSignedIssuerMetadata,
            certificates: &[&str],
            configuration_ids: &[String],
            now: reallyme_wallet_types::UnixTimestamp,
        ) -> crate::FlowResult<()> {
            assert_eq!(
                metadata.metadata().credential_issuer,
                "https://issuer.example"
            );
            assert_eq!(certificates, ["signed-provider-registration-fixture"]);
            assert_eq!(configuration_ids, ["pid"]);
            assert_eq!(now.as_seconds(), 1_700_000_100);
            if self.0 {
                Ok(())
            } else {
                Err(crate::FlowError::new(
                    FlowErrorReason::InvalidIssuerMetadataProfile,
                ))
            }
        }
    }

    let metadata = verified_registration_metadata(
        SignedMetadataSignerTrustPurpose::WalletRelyingPartyAccessCertificate,
        true,
    )?;
    let server = reallyme_openid_oauth::AuthorizationServerMetadata::new(
        "https://issuer.example".to_owned(),
    )
    .map_err(|_| TestError::MissingCredentialRequest)?;
    let reuse = ReuseMethodSet::new(ReuseMethodSet::ONCE_ONLY)
        .map_err(|_| TestError::MissingCredentialRequest)?;
    let now = reallyme_wallet_types::UnixTimestamp::from_seconds(1_700_000_100)
        .map_err(|_| TestError::MissingCredentialRequest)?;
    let profile = OpenId4VciIssuerMetadataProfile::EuEtsiTs119472Part3;
    let insecure = start_openid4vci_issuance_with_verified_metadata_profile(
        offer()?,
        &metadata,
        profile,
        CredentialOfferGrantType::AuthorizationCode,
        server.issuer.clone(),
        reuse,
    );
    assert_eq!(
        insecure.err().map(|err| err.reason),
        Some(FlowErrorReason::InvalidIssuerMetadataProfile)
    );
    for accepted in [true, false] {
        let result = crate::start_eu_openid4vci_issuance(
            offer()?,
            &metadata,
            CredentialOfferGrantType::AuthorizationCode,
            &server,
            reuse,
            &crate::EuIssuerRegistrationVerification {
                verifier: &TrustAdapter(accepted),
                now,
            },
        );
        assert_eq!(result.is_ok(), accepted);
    }
    Ok(())
}

#[test]
fn never_starts_issuance_with_an_unhandled_policy_declaration() -> Result<(), TestError> {
    let mut metadata = issuer_metadata()?;
    let grant = CredentialOfferGrantType::AuthorizationCode;
    let authorization_server = "https://issuer.example";
    let unrestricted = crate::start_openid4vci_issuance(
        offer()?,
        &metadata,
        grant,
        authorization_server.to_owned(),
    )?;
    assert_eq!(unrestricted.state(), &IssuanceState::OfferReceived);

    for policy in [
        json!(null),
        json!({}),
        json!({"policy_uri": "https://issuer.example/policies/limited"}),
    ] {
        metadata
            .credential_configurations_supported
            .get_mut("pid")
            .ok_or(TestError::MissingCredentialRequest)?
            .credential_metadata = Some(json!({"embedded_disclosure_policy": policy}));

        let result = crate::start_openid4vci_issuance(
            offer()?,
            &metadata,
            grant,
            authorization_server.to_owned(),
        );
        assert!(matches!(
            result,
            Err(error) if error.reason == FlowErrorReason::UnsupportedEmbeddedDisclosurePolicy
        ));
    }
    Ok(())
}
