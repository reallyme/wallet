// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validate issuer profiles and the policies of the selected configurations.

use openid4vci_profiles::{
    parse_credential_reuse_policy, parse_eu_credential_reuse_policy, ReuseMethodSet,
    SelectedCredentialReusePolicy,
};
use openid4vci_types::IssuerMetadata;
use reallyme_etsi_eaa_conformance::{
    validate_eu_issuer_information, validate_issuer_information, IssuerInformationEntry,
};
use reallyme_wallet_types::{
    CredentialReuseMethod, CredentialReusePolicySelection, NonEmptyIdentifier,
    OpenId4VciIssuerMetadataProfile,
};

use crate::{FlowError, FlowErrorReason, FlowResult};

// IT-Wallet 1.5.0 section 5.5.6 places this declaration in credential_metadata.
const EMBEDDED_DISCLOSURE_POLICY: &str = "embedded_disclosure_policy";

pub(super) fn validate_issuer_metadata_profile(
    issuer_metadata: &IssuerMetadata,
    profile: OpenId4VciIssuerMetadataProfile,
) -> FlowResult<()> {
    if profile == OpenId4VciIssuerMetadataProfile::OpenId4Vci {
        return Ok(());
    }
    let issuer_information = issuer_metadata
        .issuer_info
        .as_deref()
        .ok_or_else(|| FlowError::new(FlowErrorReason::InvalidIssuerMetadataProfile))?;
    let entries = issuer_information
        .iter()
        .map(|entry| IssuerInformationEntry {
            format: entry.format.as_str(),
            data: &entry.data,
        })
        .collect::<Vec<_>>();
    let result = if profile == OpenId4VciIssuerMetadataProfile::EuEtsiTs119472Part3 {
        validate_eu_issuer_information(&entries)
    } else {
        validate_issuer_information(&entries)
    };
    result
        .map(|_| ())
        .map_err(|_| FlowError::new(FlowErrorReason::InvalidIssuerMetadataProfile))
}

pub(super) fn select_credential_reuse_policies(
    credential_configuration_ids: &[String],
    issuer_metadata: &IssuerMetadata,
    profile: OpenId4VciIssuerMetadataProfile,
    supported_reuse_methods: ReuseMethodSet,
) -> FlowResult<Vec<CredentialReusePolicySelection>> {
    credential_configuration_ids
        .iter()
        .map(|configuration_id| {
            let configuration = issuer_metadata
                .credential_configurations_supported
                .get(configuration_id)
                .ok_or_else(|| FlowError::new(FlowErrorReason::InvalidOpenId4VciState))?;
            let metadata = configuration.credential_metadata.as_ref();
            // The stored credential has no authenticated policy binding. Even
            // a URI-only declaration needs a bound policy before this Wallet
            // can safely accept the credential for later presentation.
            if metadata
                .and_then(|metadata| metadata.get(EMBEDDED_DISCLOSURE_POLICY))
                .is_some()
            {
                return Err(FlowError::new(
                    FlowErrorReason::UnsupportedEmbeddedDisclosurePolicy,
                ));
            }
            let policy = if profile == OpenId4VciIssuerMetadataProfile::EuEtsiTs119472Part3 {
                parse_eu_credential_reuse_policy(metadata)
            } else {
                parse_credential_reuse_policy(metadata)
            }
            .map_err(|_| FlowError::new(FlowErrorReason::InvalidCredentialReusePolicy))?;
            let selected = policy
                .select_first_supported_policy(supported_reuse_methods)
                .ok_or_else(|| FlowError::new(FlowErrorReason::UnsupportedCredentialReusePolicy))?;
            build_credential_reuse_selection(configuration_id, selected)
        })
        .collect()
}

fn build_credential_reuse_selection(
    configuration_id: &str,
    selected: SelectedCredentialReusePolicy,
) -> FlowResult<CredentialReusePolicySelection> {
    let credential_configuration_id = NonEmptyIdentifier::new(configuration_id.to_owned())
        .map_err(|_| FlowError::new(FlowErrorReason::InvalidCredentialReusePolicy))?;
    let (method, batch_size, reissue_trigger_unused, lifetime_left) = match selected {
        SelectedCredentialReusePolicy::Unrestricted => {
            (CredentialReuseMethod::Unrestricted, None, None, None)
        }
        SelectedCredentialReusePolicy::ArfAnnexIi {
            method,
            batch_size,
            reissue_trigger_unused,
            reissue_trigger_lifetime_left_seconds,
        } => {
            let method = match method {
                openid4vci_profiles::ReuseMethod::OnceOnly => CredentialReuseMethod::OnceOnly,
                openid4vci_profiles::ReuseMethod::LimitedTime => CredentialReuseMethod::LimitedTime,
                openid4vci_profiles::ReuseMethod::RotatingBatch => {
                    CredentialReuseMethod::RotatingBatch
                }
                openid4vci_profiles::ReuseMethod::PerRelyingParty => {
                    CredentialReuseMethod::PerRelyingParty
                }
            };
            (
                method,
                batch_size,
                reissue_trigger_unused,
                reissue_trigger_lifetime_left_seconds,
            )
        }
    };
    CredentialReusePolicySelection::new(
        credential_configuration_id,
        method,
        batch_size,
        reissue_trigger_unused,
        lifetime_left,
    )
    .map_err(|_| FlowError::new(FlowErrorReason::InvalidCredentialReusePolicy))
}
