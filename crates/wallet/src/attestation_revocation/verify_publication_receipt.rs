// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Authenticate the original acknowledgement and its archived signed list.

use core::num::NonZeroU64;

use reallyme_wallet_attestation::{
    verify_wallet_attestation_status_publication, TokenStatusListFreshnessPolicy, TokenStatusValue,
    MAX_WALLET_ATTESTATION_STATUS_PUBLICATION_BYTES,
};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::wallet_attestation_revocation::{
    encode_wallet_attestation_revocation_publication,
    validate_wallet_attestation_revocation_receipt,
};
use zeroize::Zeroizing;

use super::{
    WalletAttestationRevocationError, WalletAttestationRevocationReceiptVerifier,
    WalletAttestationRevocationResult,
};
use pb::WalletAttestationRevocationFailureReason as Reason;

/// Original Wallet Provider acknowledgement and exact signed list bytes.
pub struct CommittedWalletAttestationRevocationPublication {
    /// The receipt originally committed for this attempt and list revision.
    pub receipt: pb::WalletAttestationRevocationReceipt,
    /// The compact Token Status List JWT committed with the acknowledgement.
    pub status_list_jwt: Zeroizing<Vec<u8>>,
}

/// Exact inputs to the provider's configured acknowledgement signature verifier.
pub struct WalletAttestationRevocationAcknowledgement<'a> {
    /// Wallet Provider selected by protected configuration.
    pub provider_trust_source_id: &'a [u8; 32],
    /// Historical publication time authenticated by the durable archive.
    pub published_at_unix: u64,
    /// Protobuf type URL used as the signature domain.
    pub signature_domain: &'static str,
    /// Bounded, canonical Protobuf claims authenticated by the provider.
    pub publication_claims: &'a [u8],
    /// The provider's original signature evidence in the configured format.
    pub provider_authentication: &'a [u8],
}

/// Trusted access to committed publication and provider signing authorities.
pub trait WalletAttestationRevocationPublicationSource: Send + Sync {
    /// Read the original committed acknowledgement, keyed by the full intent
    /// and immutable publication revision under the configured Wallet Provider.
    /// Bind the publication time to the trusted commit and cap the signed JWT
    /// before allocation. Do not resolve the current list from its public URI.
    fn read_committed_publication(
        &self,
        expected: &pb::WalletAttestationRevocationIntent,
        publication_revision: NonZeroU64,
        maximum_status_list_bytes: usize,
    ) -> WalletAttestationRevocationResult<CommittedWalletAttestationRevocationPublication>;

    /// Verify the original proof under the provider's configured receipt-signing
    /// policy at the archived time. Authenticate both the domain and exact claims.
    fn verify_acknowledgement(
        &self,
        acknowledgement: WalletAttestationRevocationAcknowledgement<'_>,
    ) -> WalletAttestationRevocationResult<()>;

    /// Validate the exact DER chain and the leaf's status-signing authority
    /// for this provider and URI at the archived publication time. Return the
    /// authenticated P-256 SEC1 public key; the JWT still needs verification.
    fn verify_status_list_signer(
        &self,
        provider_trust_source_id: &[u8; 32],
        status_list_uri: &str,
        chain: &[Vec<u8>],
        published_at_unix: u64,
    ) -> Option<Zeroizing<Vec<u8>>>;
}

/// Wallet's verification of receipt, original commit and signed list binding.
pub struct NativeWalletAttestationRevocationReceiptVerifier<'a> {
    provider_trust_source_id: [u8; 32],
    source: &'a dyn WalletAttestationRevocationPublicationSource,
    freshness: TokenStatusListFreshnessPolicy,
}

impl<'a> NativeWalletAttestationRevocationReceiptVerifier<'a> {
    /// Select one provider and the maximum list age permitted at publication.
    pub fn new(
        provider_trust_source_id: [u8; 32],
        source: &'a dyn WalletAttestationRevocationPublicationSource,
        freshness: TokenStatusListFreshnessPolicy,
    ) -> WalletAttestationRevocationResult<Self> {
        if provider_trust_source_id == [0; 32] || freshness.max_age_secs == 0 {
            return Err(WalletAttestationRevocationError {
                reason: Reason::InvalidRequest,
            });
        }
        Ok(Self {
            provider_trust_source_id,
            source,
            freshness,
        })
    }
}

impl WalletAttestationRevocationReceiptVerifier
    for NativeWalletAttestationRevocationReceiptVerifier<'_>
{
    fn verify_wallet_attestation_revocation_receipt(
        &self,
        expected: &pb::WalletAttestationRevocationIntent,
        receipt: &pb::WalletAttestationRevocationReceipt,
    ) -> WalletAttestationRevocationResult<()> {
        validate_wallet_attestation_revocation_receipt(receipt, expected)
            .map_err(|_| unverified())?;
        let target = expected.target.as_option().ok_or_else(unverified)?;
        if target.provider_trust_source_id.as_slice() != self.provider_trust_source_id {
            return Err(unverified());
        }
        let publication = receipt.publication.as_option().ok_or_else(unverified)?;
        let revision = NonZeroU64::new(publication.publication_revision).ok_or_else(unverified)?;
        let index = target
            .status_list_index
            .and_then(|index| usize::try_from(index).ok())
            .ok_or_else(unverified)?;
        let claims = encode_wallet_attestation_revocation_publication(publication)
            .map_err(|_| unverified())?;
        let archived = self.source.read_committed_publication(
            expected,
            revision,
            MAX_WALLET_ATTESTATION_STATUS_PUBLICATION_BYTES,
        )?;
        if &archived.receipt != receipt
            || archived.status_list_jwt.is_empty()
            || archived.status_list_jwt.len() > MAX_WALLET_ATTESTATION_STATUS_PUBLICATION_BYTES
            || crypto_sha2_256::digest(&archived.status_list_jwt)
                .as_bytes()
                .as_slice()
                != publication.status_list_sha256.as_slice()
        {
            return Err(unverified());
        }
        // The equality check above binds the receipt's time to the original
        // commit. Evaluate the archived JWT at that time even after expiry.
        let published_at =
            u64::try_from(publication.published_at_unix).map_err(|_| unverified())?;
        self.source
            .verify_acknowledgement(WalletAttestationRevocationAcknowledgement {
                provider_trust_source_id: &self.provider_trust_source_id,
                published_at_unix: published_at,
                signature_domain: pb::WalletAttestationRevocationPublication::TYPE_URL,
                publication_claims: &claims,
                provider_authentication: &receipt.provider_authentication,
            })?;
        let status = verify_wallet_attestation_status_publication(
            &archived.status_list_jwt,
            target.status_list_uri.as_str(),
            index,
            published_at,
            self.freshness,
            |chain, now| {
                self.source.verify_status_list_signer(
                    &self.provider_trust_source_id,
                    target.status_list_uri.as_str(),
                    chain,
                    now,
                )
            },
        )
        .map_err(|_| unverified())?;
        if status != TokenStatusValue::Invalid {
            return Err(unverified());
        }
        Ok(())
    }
}

const fn unverified() -> WalletAttestationRevocationError {
    WalletAttestationRevocationError {
        reason: Reason::PublicationUnverified,
    }
}

#[cfg(test)]
#[path = "verify_publication_receipt_tests.rs"]
mod tests;
