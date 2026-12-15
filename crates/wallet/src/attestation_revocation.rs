// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Native ports for provider-authorized WIA revocation.

use reallyme_wallet_attestation::AuthenticatedWalletAttestationStatusReference;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::wallet_attestation_revocation::validate_commit_wallet_attestation_revocation_request;
use reallyme_wallet_types::UnixTimestamp;

mod durable_provider;
mod verify_publication_receipt;

pub use durable_provider::{
    NativeWalletAttestationRevocationProvider, WalletAttestationRevocationAction,
    WalletAttestationRevocationAuthority, WalletAttestationRevocationPermit,
};
pub use verify_publication_receipt::{
    CommittedWalletAttestationRevocationPublication,
    NativeWalletAttestationRevocationReceiptVerifier, WalletAttestationRevocationAcknowledgement,
    WalletAttestationRevocationPublicationSource,
};

/// Typed failure from the Wallet or Wallet Provider revocation boundary.
pub type WalletAttestationRevocationResult<T> = Result<T, WalletAttestationRevocationError>;

/// Failure to bind, authorize, commit, recover, or authenticate a revocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("wallet attestation revocation failed")]
pub struct WalletAttestationRevocationError {
    /// Stable protobuf reason without actor or assignment data.
    pub reason: pb::WalletAttestationRevocationFailureReason,
}

/// An untrusted commit request whose WIA fields match the exact authenticated
/// reference. The Wallet Unit, assignment revision, and actor still require
/// authorization from the issuing provider inside its durable transaction.
pub struct BoundWalletAttestationRevocation<'a> {
    request: &'a pb::CommitWalletAttestationRevocationRequest,
    reference: &'a AuthenticatedWalletAttestationStatusReference,
}

impl<'a> BoundWalletAttestationRevocation<'a> {
    /// Bind the request to the authenticated WIA using the host's trusted clock.
    pub fn new(
        request: &'a pb::CommitWalletAttestationRevocationRequest,
        reference: &'a AuthenticatedWalletAttestationStatusReference,
        now: UnixTimestamp,
    ) -> WalletAttestationRevocationResult<Self> {
        use pb::WalletAttestationRevocationFailureReason as Reason;

        let invalid = WalletAttestationRevocationError {
            reason: Reason::InvalidRequest,
        };
        let mismatch = WalletAttestationRevocationError {
            reason: Reason::AssignmentMismatch,
        };
        validate_commit_wallet_attestation_revocation_request(request).map_err(|_| invalid)?;
        let target = request
            .intent
            .as_option()
            .and_then(|intent| intent.target.as_option())
            .ok_or(invalid)?;
        let evidence = reference.trust_evidence();
        let source = evidence.decision_evidence().source.ok_or(mismatch)?;
        let status = reference.status();
        if now.as_seconds() != reference.evaluated_at_unix() {
            return Err(invalid);
        }
        if target.provider_trust_source_id.as_slice() != source.source_id
            || target.attestation_signer_spki_sha256.as_slice() != evidence.signer_spki_sha256()
            || target.attestation_sha256.as_slice() != evidence.client_attestation_sha256()
            || target.status_list_uri.as_str() != status.uri()
            || target.status_list_index != Some(status.index())
        {
            return Err(mismatch);
        }
        Ok(Self { request, reference })
    }

    /// Borrow the shaped provider request, including the opaque actor evidence.
    #[must_use]
    pub const fn request(&self) -> &pb::CommitWalletAttestationRevocationRequest {
        self.request
    }

    /// Borrow the Wallet-authenticated reference for the assignment lookup.
    #[must_use]
    pub const fn reference(&self) -> &AuthenticatedWalletAttestationStatusReference {
        self.reference
    }
}

/// Provider-owned assignment, authorization, and durable publication storage.
pub trait WalletAttestationRevocationProvider: Send + Sync {
    /// Authenticate the actor independently and authorize revocation of the
    /// recorded assignment for the exact provider, Wallet Unit, and entry.
    /// Check the expected revision, record the complete attempt, revoke the
    /// assignment, and enqueue publication atomically. Verify the reference is
    /// still current at mutation. Reauthorize retries, return the original
    /// result for exact attempts, and reject changed intent without mutation.
    fn commit_wallet_attestation_revocation(
        &self,
        bound: &BoundWalletAttestationRevocation<'_>,
    ) -> WalletAttestationRevocationResult<pb::WalletAttestationRevocationResponse>;

    /// Reauthorize the actor for an exact committed attempt and read its
    /// original pending state or authenticated publication acknowledgement.
    /// A missing attempt must not write, revoke, or enqueue any publication.
    fn get_wallet_attestation_revocation(
        &self,
        request: &pb::GetWalletAttestationRevocationRequest,
    ) -> WalletAttestationRevocationResult<pb::WalletAttestationRevocationResponse>;
}

/// Provider-specific trust for historical publication acknowledgements.
pub trait WalletAttestationRevocationReceiptVerifier: Send + Sync {
    /// Authenticate the Wallet Provider's receipt for the full expected intent.
    /// Check the canonical signed publication claims against the durable provider
    /// acknowledgement and the exact signed Token Status List bytes, URI, and
    /// assigned invalid entry. Caller-provided proof and current status alone
    /// do not establish publication by this attempt.
    fn verify_wallet_attestation_revocation_receipt(
        &self,
        expected: &pb::WalletAttestationRevocationIntent,
        receipt: &pb::WalletAttestationRevocationReceipt,
    ) -> WalletAttestationRevocationResult<()>;
}
