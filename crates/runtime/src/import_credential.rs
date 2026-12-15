// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Admit only records produced by the configured live credential verifier.

use buffa::{Message, MessageField};
use reallyme_wallet_inventory::import_validated_credential;
use reallyme_wallet_lifecycle::WalletOperation;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::convert::{
    credential_format_from_proto, credential_record_from_proto,
};
use reallyme_wallet_types::{
    CredentialFormat, CredentialRecordId, IssuerId, KeyHandleId, NonEmptyIdentifier,
    RecordRevision, SignedCredentialIssuer,
};
use zeroize::Zeroizing;

use crate::{
    RuntimeError, RuntimeErrorReason, RuntimeResult, WalletCoreRuntime, WalletRuntimeBackend,
};

/// Host capability authenticating and encrypting credential admission material.
///
/// Implementations must use the format owner's verification APIs to validate
/// the exact input's signature, authorized issuer/trust chain, current validity
/// and status, and holder binding. Resolve the named holder key in the bound
/// wallet and require proof of possession; a matching caller-supplied public
/// key or private-bundle claim alone is insufficient. Verify every private
/// opening against the signed commitment. Encrypt the verified credential and
/// private material under the host's storage policy, returning that exact record.
/// Bound `valid_until` by the earliest expiry of the credential and all evidence
/// and authorizations used in this decision; the runtime rechecks it at commit.
/// Use `record.issuer_valid_until` for the exact signed expiry when established.
/// Leave the field absent if the verifier has no authenticated expiry.
///
/// Neither an issuer key supplied by an untrusted caller, a caller's validation
/// flags, nor a previously serialized receipt establishes trust. Unsupported
/// formats, missing checks, unresolved status, or unavailable keys fail closed.
/// The receipt is consumed in-process and is never accepted from the wire.
pub trait CredentialImportVerifier: Send + Sync {
    /// Verify at the runtime's trusted time and bind the encrypted result to context.
    fn verify_credential_import(
        &self,
        request: &pb::ImportCredentialRequest,
        context: &pb::CredentialImportVerificationContext,
    ) -> RuntimeResult<pb::CredentialImportReceipt>;
}

// A long verification must be repeated rather than commit an arbitrarily old
// validity/status decision after an external trust or status service stalls.
const MAX_VERIFICATION_AGE_SECONDS: i64 = 120;

fn invalid() -> RuntimeError {
    RuntimeError::new(RuntimeErrorReason::InvalidRequest)
}

impl<B: WalletRuntimeBackend> WalletCoreRuntime<B> {
    /// Configure the live verification and encrypted-record construction capability.
    ///
    /// No capability is installed by default. Storage access alone cannot admit
    /// credentials. Identity hosts compose their SSI/format verifier, trusted
    /// issuer resolver, holder keystore, status policy, and record encryption here.
    #[must_use]
    pub fn with_credential_import_verifier<V: CredentialImportVerifier + 'static>(
        mut self,
        verifier: V,
    ) -> Self {
        self.credential_import_verifier = Some(Box::new(verifier));
        self
    }

    pub(crate) fn validate_import_capability(
        &self,
        request: &pb::ImportCredentialRequest,
    ) -> RuntimeResult<()> {
        if self.credential_import_verifier.is_none() {
            return Err(RuntimeError::new(
                RuntimeErrorReason::ProviderCapabilityUnsupported,
            ));
        }
        NonEmptyIdentifier::new(request.wallet_instance_id.as_str().to_owned())
            .map_err(|_| invalid())?;
        CredentialRecordId::new(request.credential_id.as_str().to_owned())
            .map_err(|_| invalid())?;
        IssuerId::new(request.issuer_id.as_str().to_owned()).map_err(|_| invalid())?;
        SignedCredentialIssuer::new(request.signed_issuer.as_str().to_owned())
            .map_err(|_| invalid())?;
        KeyHandleId::new(request.holder_key_handle_id.as_str().to_owned())
            .map_err(|_| invalid())?;
        let format = credential_format_from_proto(request.format.as_known().ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
        match request.material.as_ref() {
            Some(pb::import_credential_request::Material::NativeCredential(material))
                if format == CredentialFormat::ReallyMeZkV1
                    && material.credential.as_option().is_some()
                    && material.subject_bundle.as_option().is_some() =>
            {
                Ok(())
            }
            Some(pb::import_credential_request::Material::EncodedCredential(bytes))
                if format != CredentialFormat::ReallyMeZkV1 && !bytes.is_empty() =>
            {
                Ok(())
            }
            _ => Err(invalid()),
        }
    }

    pub(crate) fn import_credential(
        &mut self,
        request: pb::ImportCredentialRequest,
    ) -> RuntimeResult<(pb::ImportCredentialResponse, Option<RecordRevision>)> {
        self.validate_import_capability(&request)?;
        let wallet_id = NonEmptyIdentifier::new(request.wallet_instance_id.as_str().to_owned())
            .map_err(|_| invalid())?;
        self.require_bound_wallet(&wallet_id)?;
        let now = self.backend_mut().trusted_now()?;
        // The outer operation codec already bounded the complete canonical
        // request before reserving the journal or entering this handler.
        let capacity = usize::try_from(request.try_encoded_len().map_err(|_| invalid())?)
            .map_err(|_| invalid())?;
        let mut canonical = Zeroizing::new(Vec::new());
        canonical
            .try_reserve_exact(capacity)
            .map_err(|_| invalid())?;
        request
            .try_encode_bounded(
                u32::try_from(reallyme_wallet_proto_codec::MAX_WALLET_PROTO_MESSAGE_BYTES)
                    .map_err(|_| invalid())?,
                &mut *canonical,
            )
            .map_err(|_| invalid())?;
        let context = pb::CredentialImportVerificationContext {
            wallet_instance_id: request.wallet_instance_id.clone(),
            request_digest: crypto_sha2_256::digest(canonical.as_slice())
                .into_bytes()
                .to_vec()
                .into(),
            verified_at: MessageField::some(pb::UnixTimestamp {
                seconds: now.as_seconds(),
            }),
        };
        let verifier = self
            .credential_import_verifier
            .as_ref()
            .ok_or_else(|| RuntimeError::new(RuntimeErrorReason::ProviderCapabilityUnsupported))?;
        let receipt = verifier.verify_credential_import(&request, &context)?;
        if receipt.context.as_option() != Some(&context) {
            return Err(invalid());
        }
        let deadline = receipt.valid_until.as_option().ok_or_else(invalid)?.seconds;
        if deadline <= now.as_seconds() {
            return Err(invalid());
        }
        let record = receipt.record.as_option().ok_or_else(invalid)?;
        if record.id != request.credential_id
            || record.issuer_id != request.issuer_id
            || record.signed_issuer != request.signed_issuer
            || record.holder_key_handle_id != request.holder_key_handle_id
            || record.format != request.format
            || record.received_at.as_option().map(|time| time.seconds) != Some(now.as_seconds())
        {
            return Err(invalid());
        }
        let record = credential_record_from_proto(record).map_err(|_| invalid())?;
        if record
            .issuer_valid_until()
            .is_some_and(|expiry| deadline > expiry.as_seconds())
        {
            return Err(invalid());
        }
        let record = import_validated_credential(record).map_err(|_| invalid())?;
        let after = self.backend_mut().trusted_now()?;
        let age = after
            .as_seconds()
            .checked_sub(now.as_seconds())
            .ok_or_else(|| RuntimeError::new(RuntimeErrorReason::RecordClockSkew))?;
        if !(0..=MAX_VERIFICATION_AGE_SECONDS).contains(&age) || after.as_seconds() >= deadline {
            return Err(RuntimeError::new(RuntimeErrorReason::RecordClockSkew));
        }
        self.backend_mut()
            .authorize_wallet_operation(WalletOperation::BeginIssuance)?;
        let expected_id = record.id.clone();
        let (stored_id, revision) = self
            .backend_mut()
            .create_credential_record_with_revision(record)?;
        if stored_id != expected_id || revision.is_some_and(|value| value.value() == 0) {
            return Err(RuntimeError::new(
                RuntimeErrorReason::CredentialStoreRejected,
            ));
        }
        Ok((
            pb::ImportCredentialResponse {
                credential_id: stored_id.as_str().to_owned().into(),
            },
            revision,
        ))
    }
}
