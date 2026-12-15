// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Check the authenticated publication for a Wallet Instance Attestation.

use reallyme_credential_status::{
    verify_token_status_list_jwt_with_x5c, TokenStatusListError, TokenStatusListFreshnessPolicy,
    TokenStatusValue,
};
use reallyme_jose::jws::MAX_COMPACT_JWS_BYTES;
use reallyme_openid_oauth::{
    authenticate_wallet_attestation_status_reference,
    AuthenticatedWalletAttestationStatusReference, Reason, WalletAttestationStatusVerifier,
};
use reallyme_ssi_proto::generated::proto::identity::trust::v1::AuthenticateWalletAttestationStatusReferenceRequest;
use thiserror::Error;
use zeroize::Zeroizing;

/// Outcome of a read-only attestation status check.
pub type WalletAttestationStatusResult<T> = Result<T, WalletAttestationStatusError>;

/// Maximum size of a compact Wallet Provider Token Status List JWT.
pub const MAX_WALLET_ATTESTATION_STATUS_PUBLICATION_BYTES: usize = MAX_COMPACT_JWS_BYTES;

/// Failure to establish an authenticated status value.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[error("wallet attestation status check failed")]
pub struct WalletAttestationStatusError {
    reason: WalletAttestationStatusErrorReason,
}

impl WalletAttestationStatusError {
    /// Create a status error from its typed reason.
    #[must_use]
    pub const fn new(reason: WalletAttestationStatusErrorReason) -> Self {
        Self { reason }
    }

    /// Return the reason without exposing attestation or publication data.
    #[must_use]
    pub const fn reason(self) -> WalletAttestationStatusErrorReason {
        self.reason
    }
}

/// Typed reasons a Wallet Instance Attestation status check can fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalletAttestationStatusErrorReason {
    /// The signed attestation or its maintenance reference could not be authenticated.
    ReferenceRejected(Reason),
    /// The Wallet Provider's provisioned publication could not be read.
    PublicationUnavailable,
    /// Publication bytes violate the compact JWT input boundary.
    InvalidPublication,
    /// The publication signature, claims, or freshness check failed.
    PublicationRejected(TokenStatusListError),
    /// The index cannot be represented on this platform.
    InvalidIndex,
}

/// Trusted host access to one Wallet Provider's status publications.
pub trait WalletAttestationStatusPublicationSource {
    /// Read the compact JWT for the reference's exact, provisioned publication.
    ///
    /// Bind the publication to the authenticated Wallet Provider and enforce
    /// transport policy before retrieval. Honor `maximum_bytes` while reading.
    fn read_token_status_list(
        &self,
        reference: &AuthenticatedWalletAttestationStatusReference,
        maximum_bytes: usize,
    ) -> WalletAttestationStatusResult<Zeroizing<Vec<u8>>>;

    /// Return the P-256 public key of an authenticated status-signing leaf.
    ///
    /// Validate the exact leaf-first DER path at the reference evaluation time
    /// under the provisioned Wallet Provider's status-signing authority. The
    /// WIA signing key and the status-list signing key serve different purposes.
    fn verify_token_status_list_signer(
        &self,
        reference: &AuthenticatedWalletAttestationStatusReference,
        certificate_chain: &[Vec<u8>],
    ) -> Option<Zeroizing<Vec<u8>>>;
}

/// Resolve the exact signed status-list entry for a Wallet Instance Attestation.
///
/// The host provides the trust configuration, clock, and freshness policy.
/// SSI authenticates the attestation reference before any publication I/O and
/// checks the separate maintenance window. A status result carries no issuance
/// authorization and consumes no OAuth proof of possession.
pub fn check_wallet_attestation_status(
    request: &AuthenticateWalletAttestationStatusReferenceRequest,
    verifier: &dyn WalletAttestationStatusVerifier,
    source: &dyn WalletAttestationStatusPublicationSource,
    freshness: TokenStatusListFreshnessPolicy,
) -> WalletAttestationStatusResult<TokenStatusValue> {
    use WalletAttestationStatusErrorReason as Error;

    let reference =
        authenticate_wallet_attestation_status_reference(request, verifier).map_err(|error| {
            WalletAttestationStatusError::new(Error::ReferenceRejected(error.reason()))
        })?;
    let now = u64::try_from(reference.evaluated_at_unix()).map_err(|_| {
        WalletAttestationStatusError::new(Error::ReferenceRejected(
            Reason::InvalidWalletAttestationStatusRequest,
        ))
    })?;
    let index = usize::try_from(reference.status().index())
        .map_err(|_| WalletAttestationStatusError::new(Error::InvalidIndex))?;
    let publication = source
        .read_token_status_list(&reference, MAX_WALLET_ATTESTATION_STATUS_PUBLICATION_BYTES)?;
    verify_wallet_attestation_status_publication(
        &publication,
        reference.status().uri(),
        index,
        now,
        freshness,
        |chain, _| source.verify_token_status_list_signer(&reference, chain),
    )
}

/// Authenticate a signed list entry for an already bound URI, index, and time.
/// The caller establishes these coordinates independently of the publication
/// and supplies the Wallet Provider's purpose-specific certificate trust.
pub fn verify_wallet_attestation_status_publication(
    publication: &[u8],
    expected_uri: &str,
    index: usize,
    evaluated_at_unix: u64,
    freshness: TokenStatusListFreshnessPolicy,
    verify_signer: impl FnOnce(&[Vec<u8>], u64) -> Option<Zeroizing<Vec<u8>>>,
) -> WalletAttestationStatusResult<TokenStatusValue> {
    use WalletAttestationStatusErrorReason as Error;

    let invalid = || WalletAttestationStatusError::new(Error::InvalidPublication);
    let rejected = |error| WalletAttestationStatusError::new(Error::PublicationRejected(error));
    if publication.is_empty() || publication.len() > MAX_WALLET_ATTESTATION_STATUS_PUBLICATION_BYTES
    {
        return Err(invalid());
    }
    let compact = core::str::from_utf8(publication).map_err(|_| invalid())?;
    let list = verify_token_status_list_jwt_with_x5c(
        compact,
        |chain, now| verify_signer(chain, now).map(|mut key| core::mem::take(&mut *key)),
        expected_uri,
        evaluated_at_unix,
        freshness,
    )
    .map_err(rejected)?;
    list.status(index).map_err(rejected)
}

#[cfg(test)]
#[path = "check_status_tests.rs"]
mod tests;
