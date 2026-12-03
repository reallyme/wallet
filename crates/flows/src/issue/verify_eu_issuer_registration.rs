// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Provider registration policy at the authenticated EU issuance boundary.

use reallyme_openid4vci_wallet::{SignedMetadataSignerTrustPurpose, VerifiedSignedIssuerMetadata};
use reallyme_wallet_types::UnixTimestamp;

use crate::{FlowError, FlowErrorReason, FlowResult};

const REGISTRATION_CERTIFICATE_FORMAT: &str = "registration_cert";

/// Deployment trust adapter for EU PID and EAA provider registration.
pub trait EuIssuerRegistrationVerifier {
    /// Authenticates the supplied certificate material against a current
    /// registrar trust and status decision, matches its provider identity to
    /// the metadata's verified access certificate, and verifies the provider
    /// entitlement and registered format/type for every selected configuration.
    ///
    /// The adapter must fail closed on missing or indeterminate evidence.
    /// A registrar-data document cannot replace the provider certificate.
    fn verify_registered_issuance(
        &self,
        metadata: &VerifiedSignedIssuerMetadata,
        certificates: &[&str],
        credential_configuration_ids: &[String],
        now: UnixTimestamp,
    ) -> FlowResult<()>;
}

/// Trust provider and current evaluation time for an EU issuance decision.
pub struct EuIssuerRegistrationVerification<'a> {
    /// Provider registration trust adapter for the current deployment.
    pub verifier: &'a dyn EuIssuerRegistrationVerifier,
    /// Trusted UTC time.
    pub now: UnixTimestamp,
}

impl EuIssuerRegistrationVerification<'_> {
    pub(crate) fn verify(
        &self,
        metadata: &VerifiedSignedIssuerMetadata,
        credential_configuration_ids: &[String],
    ) -> FlowResult<()> {
        let trust = metadata.trust_evidence();
        let now = self.now.as_seconds();
        if trust.signer_trust_purpose()
            != SignedMetadataSignerTrustPurpose::WalletRelyingPartyAccessCertificate
            || now < trust.evaluated_at()
            || now > trust.valid_until()
            || metadata.expires_at().is_some_and(|expires| now >= expires)
            || credential_configuration_ids.is_empty()
        {
            return Err(invalid_registration());
        }
        let information = metadata
            .metadata()
            .issuer_info
            .as_deref()
            .ok_or_else(invalid_registration)?;
        let certificates = information
            .iter()
            .filter(|entry| entry.format == REGISTRATION_CERTIFICATE_FORMAT)
            .map(|entry| entry.data.as_str().ok_or_else(invalid_registration))
            .collect::<FlowResult<Vec<_>>>()?;
        if certificates.is_empty() {
            return Err(invalid_registration());
        }
        self.verifier.verify_registered_issuance(
            metadata,
            &certificates,
            credential_configuration_ids,
            self.now,
        )
    }
}

const fn invalid_registration() -> FlowError {
    FlowError::new(FlowErrorReason::InvalidIssuerMetadataProfile)
}
