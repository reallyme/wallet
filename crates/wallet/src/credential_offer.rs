// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Authorize, reserve, verify, and commit one credential offer.

use reallyme_wallet_flows::{
    complete_credential_offer::{
        complete_standalone_offer, decide_openid4vci_consent, standalone_offer_digest,
        supports_standalone_offer, IssuanceConsentOutcome,
    },
    IssuanceConsentProvider, IssuanceState, IssuedCredentialVerifier, OpenId4VciIssuanceSession,
};
use reallyme_wallet_lifecycle::{
    ensure_wallet_operation_allowed, wallet_execution_input_commitment, WalletLifecycleRecord,
    WalletOperation,
};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::{
    credential_offer::{
        decode_accept_credential_offer_request, encode_accept_credential_offer_request,
        encode_accept_credential_offer_response, encode_credential_offer_attempt_scope,
    },
    ProtoResult,
};
use reallyme_wallet_runtime::WalletCredentialOfferExecutor;
use reallyme_wallet_storage::{
    CommittedCredentialOffer, CredentialInventoryStorageProfile, CredentialOfferAttempt,
    CredentialOfferAttemptState, CredentialOfferStore, OperationIdempotencyKey,
    OperationRequestDigest, StorageError, StorageErrorReason,
};
use reallyme_wallet_types::{
    CredentialFormat, CredentialRecordId, KeyHandleId, NonEmptyIdentifier, UnixTimestamp,
};
use zeroize::Zeroizing;

mod error;
pub use error::{CredentialOfferError, CredentialOfferResult};
use pb::accept_credential_offer_response::Outcome;

const ATTEMPT_KEY_DOMAIN: &[u8] = b"reallyme.wallet/credential-offer-attempt/v1";
const MAX_VERIFICATION_AGE_SECONDS: i64 = 120;

/// A live, host-authenticated fence for the configured Wallet Unit and holder.
/// The host holds the grant and lifecycle authority through synchronous storage
/// operations and the first write of a protocol effect. It must source time
/// independently and prevent revocation from racing those actions.
pub trait CredentialOfferPermit {
    /// The full protected lifecycle record authenticated by the host.
    fn lifecycle(&self) -> &WalletLifecycleRecord;
    /// The holder key authorized for this attempt in the configured wallet.
    fn holder(&self) -> &KeyHandleId;
    /// A stable nonzero fingerprint of the authorized caller and grant scope.
    /// Change it if the grant is revoked or replaced, even for the same caller.
    fn principal_scope(&self) -> &OperationRequestDigest;
    /// Trusted clock independent of client and issuer input.
    fn now(&self) -> CredentialOfferResult<UnixTimestamp>;
    /// Exclusive authorization deadline.
    fn valid_until(&self) -> UnixTimestamp;
}

/// Acquires a current holder grant from an authenticated local or hosted wallet.
pub trait CredentialOfferAuthority {
    /// Authorize the configured caller for issuance in this Wallet Unit.
    fn acquire(
        &self,
        wallet: &NonEmptyIdentifier,
    ) -> CredentialOfferResult<Box<dyn CredentialOfferPermit + '_>>;
}

/// Obtain a current permit to hold through the first external write of an effect.
pub type CredentialOfferEffectFence<'a> =
    dyn Fn() -> CredentialOfferResult<Box<dyn CredentialOfferPermit + 'a>> + 'a;

/// Configured protocol services for one Wallet offer interaction.
/// Implementations use the OpenID4VCI owner for wire parsing, validation,
/// transport and flow transitions. The same provider supplies trusted user
/// interaction and exact credential verification.
pub trait CredentialOfferProtocol: IssuanceConsentProvider + IssuedCredentialVerifier {
    /// Resolve the exact generated launch under configured issuer trust. Only
    /// discovery reads are allowed here. Do not start an issuer interaction.
    fn resolve(
        &mut self,
        request: &pb::AcceptCredentialOfferRequest,
    ) -> CredentialOfferResult<OpenId4VciIssuanceSession>;

    /// Start the first dispatch once, with Wallet's recorded user approval.
    /// Acquire `check_authority` immediately before each external effect and
    /// hold the returned permit through its first write. Pair
    /// each effect with its exact durable protocol reservation and retain the
    /// original authenticated response or its protected checkpoint for recovery.
    /// Any error after entering dispatch leaves an uncertain reservation.
    fn dispatch(
        &mut self,
        attempt: &CredentialOfferAttempt,
        approved: OpenId4VciIssuanceSession,
        check_authority: &CredentialOfferEffectFence<'_>,
    ) -> CredentialOfferResult<OpenId4VciIssuanceSession>;

    /// Recover the exact prior authenticated response or protected live flow.
    /// The reservation grants no right to resend an earlier effect. Resume
    /// issuer-paced deferred polling only from the original authenticated
    /// pending response using Wallet's separate durable polling guard and a
    /// fresh `check_authority` before each poll. Unknown delivery returns `None`.
    fn reconcile(
        &mut self,
        attempt: &CredentialOfferAttempt,
        resolved_offer: &OperationRequestDigest,
        check_authority: &CredentialOfferEffectFence<'_>,
    ) -> CredentialOfferResult<Option<OpenId4VciIssuanceSession>>;
}

/// Native implementation of the standalone Wallet credential-offer operation.
pub struct NativeCredentialOfferExecutor<'a> {
    wallet: NonEmptyIdentifier,
    authority: &'a dyn CredentialOfferAuthority,
    store: &'a mut dyn CredentialOfferStore,
    protocol: &'a mut dyn CredentialOfferProtocol,
}

impl<'a> NativeCredentialOfferExecutor<'a> {
    /// Compose the operation with a single authorized inventory and protocol host.
    #[must_use]
    pub fn new(
        wallet: NonEmptyIdentifier,
        authority: &'a dyn CredentialOfferAuthority,
        store: &'a mut dyn CredentialOfferStore,
        protocol: &'a mut dyn CredentialOfferProtocol,
    ) -> Self {
        Self {
            wallet,
            authority,
            store,
            protocol,
        }
    }

    fn execute(
        &mut self,
        request: &pb::AcceptCredentialOfferRequest,
        launch_sha256: &[u8; 32],
    ) -> CredentialOfferResult<CredentialRecordId> {
        if self.store.bound_wallet_instance_id() != &self.wallet
            || self.store.storage_profile() != CredentialInventoryStorageProfile::FullRecordLocalV1
        {
            return Err(CredentialOfferError::capability_unavailable());
        }
        let permit = self.authority.acquire(&self.wallet)?;
        let scope = OfferScope {
            holder: permit.holder().clone(),
            principal: OperationRequestDigest::new(*permit.principal_scope().as_bytes()),
            admitted_at: permit.now()?,
        };
        scope.check(&*permit, &self.wallet)?;
        let attempt = self.attempt(request, launch_sha256, &scope)?;
        let state = self.store.begin_credential_offer(&attempt)?;
        match state {
            CredentialOfferAttemptState::AwaitingDecision => {
                drop(permit);
                let (session, resolved) = self.start(request, &attempt, &scope)?;
                self.finish(&attempt, &resolved, session, &scope)
            }
            CredentialOfferAttemptState::Reserved(resolved) => {
                drop(permit);
                let check = || scope.acquire_current(self.authority, &self.wallet);
                drop(check()?);
                let session = self
                    .protocol
                    .reconcile(&attempt, &resolved, &check)
                    .map_err(|error| match error.classification() {
                        pb::AcceptCredentialOfferFailureReason::UserRejected
                        | pb::AcceptCredentialOfferFailureReason::Cancelled => {
                            CredentialOfferError::uncertain()
                        }
                        _ => error,
                    })?
                    .ok_or_else(CredentialOfferError::uncertain)?;
                self.finish(&attempt, &resolved, session, &scope)
            }
            CredentialOfferAttemptState::Rejected => Err(CredentialOfferError::user_rejected()),
            CredentialOfferAttemptState::Committed(receipt) => {
                self.read_committed(&attempt, &receipt, &scope, &*permit)
            }
        }
    }

    fn attempt(
        &self,
        request: &pb::AcceptCredentialOfferRequest,
        launch_sha256: &[u8; 32],
        scope: &OfferScope,
    ) -> CredentialOfferResult<CredentialOfferAttempt> {
        let storage_key = Zeroizing::new(
            wallet_execution_input_commitment(&[
                ATTEMPT_KEY_DOMAIN,
                self.wallet.as_str().as_bytes(),
                &request.idempotency_key,
            ])
            .map_err(|_| CredentialOfferError::invalid_binding())?,
        );
        let generated = pb::CredentialOfferAttemptScope::default()
            .with_wallet_instance_id(self.wallet.as_str())
            .with_holder_key_handle_id(scope.holder.as_str())
            .with_principal_scope(scope.principal.as_bytes().to_vec())
            .with_launch_sha256(launch_sha256.to_vec());
        let wire = encode_credential_offer_attempt_scope(&generated)
            .map_err(|_| CredentialOfferError::invalid_binding())?;
        Ok(CredentialOfferAttempt {
            key: OperationIdempotencyKey::from_slice(storage_key.as_ref())?,
            fingerprint: OperationRequestDigest::new(crypto_sha2_256::digest(&wire).into_bytes()),
        })
    }

    fn start(
        &mut self,
        request: &pb::AcceptCredentialOfferRequest,
        attempt: &CredentialOfferAttempt,
        scope: &OfferScope,
    ) -> CredentialOfferResult<(OpenId4VciIssuanceSession, OperationRequestDigest)> {
        let check = || scope.acquire_current(self.authority, &self.wallet);
        drop(check()?);
        let session = self.protocol.resolve(request)?;
        if session.state() != &IssuanceState::OfferReceived || !supports_standalone_offer(&session)
        {
            return Err(CredentialOfferError::unsupported_profile());
        }
        drop(check()?);
        let decision = decide_openid4vci_consent(session, self.protocol)?;
        let permit = self.authority.acquire(&self.wallet)?;
        scope.check(&*permit, &self.wallet)?;
        let IssuanceConsentOutcome::Approved(approved) = decision else {
            self.store.reject_credential_offer(attempt)?;
            return Err(CredentialOfferError::user_rejected());
        };
        let resolved = standalone_offer_digest(&approved)?;
        self.store
            .reserve_credential_offer_dispatch(attempt, &resolved)?;
        drop(permit);
        drop(check()?);
        let returned = self
            .protocol
            .dispatch(attempt, *approved, &check)
            .map_err(|_| CredentialOfferError::uncertain())?;
        Ok((returned, resolved))
    }

    fn finish(
        &mut self,
        attempt: &CredentialOfferAttempt,
        resolved: &OperationRequestDigest,
        session: OpenId4VciIssuanceSession,
        scope: &OfferScope,
    ) -> CredentialOfferResult<CredentialRecordId> {
        if session.state() == &IssuanceState::Deferred {
            return Err(CredentialOfferError::uncertain());
        }
        let verified_at = scope.check_current(self.authority, &self.wallet)?;
        let aggregate = complete_standalone_offer(
            session,
            resolved,
            &scope.holder,
            &attempt.key,
            verified_at,
            self.protocol,
        )?;
        let [record] = aggregate.credential_records() else {
            return Err(CredentialOfferError::invalid_binding());
        };
        let freshness = verified_at
            .as_seconds()
            .checked_add(MAX_VERIFICATION_AGE_SECONDS)
            .and_then(|seconds| UnixTimestamp::from_seconds(seconds).ok())
            .ok_or_else(CredentialOfferError::authorization_denied)?;
        let deadline = record
            .issuer_valid_until()
            .map_or(freshness, |expiry| expiry.min(freshness));
        let permit = self.authority.acquire(&self.wallet)?;
        let mut authorization = None;
        let mut check_commit = || {
            let checked = scope.check(&*permit, &self.wallet).and_then(|now| {
                if now < verified_at || now >= deadline {
                    return Err(CredentialOfferError::authorization_denied());
                }
                Ok(())
            });
            let storage_result = checked
                .as_ref()
                .map(|_| ())
                .map_err(|_| StorageError::new(StorageErrorReason::WriteRejected));
            authorization = Some(checked);
            storage_result
        };
        let result =
            self.store
                .commit_credential_offer(attempt, resolved, &aggregate, &mut check_commit);
        if let Some(Err(denial)) = authorization {
            return Err(denial);
        }
        let committed = result?;
        if authorization.is_none() || committed.aggregate != aggregate {
            return Err(CredentialOfferError::invalid_binding());
        }
        self.read_committed(attempt, &committed, scope, &*permit)
    }

    fn read_committed(
        &self,
        attempt: &CredentialOfferAttempt,
        receipt: &CommittedCredentialOffer,
        scope: &OfferScope,
        permit: &dyn CredentialOfferPermit,
    ) -> CredentialOfferResult<CredentialRecordId> {
        scope.check(permit, &self.wallet)?;
        let [record] = receipt.aggregate.credential_records() else {
            return Err(CredentialOfferError::invalid_binding());
        };
        if receipt.launch_fingerprint != attempt.fingerprint
            || receipt.aggregate.idempotency_key() != attempt.key.as_bytes()
            || record.holder_key_handle_id.as_ref() != Some(&scope.holder)
            || record.format != CredentialFormat::SdJwtVc
        {
            return Err(CredentialOfferError::invalid_binding());
        }
        let (inventory, revision) = self.store.get_credential_record(&record.id)?.into_parts();
        let expected_flow = receipt.aggregate.flow_snapshot();
        let (flow, flow_revision) = self
            .store
            .get_flow_snapshot(&expected_flow.id)?
            .into_parts();
        if &inventory != record
            || revision != receipt.credential_revision
            || &flow != expected_flow
            || flow_revision != receipt.flow_revision
        {
            return Err(CredentialOfferError::readback_mismatch());
        }
        scope.check(permit, &self.wallet)?;
        Ok(record.id.clone())
    }
}

impl WalletCredentialOfferExecutor for NativeCredentialOfferExecutor<'_> {
    fn execute_accept_credential_offer_v1(
        &mut self,
        request_bytes: &[u8],
    ) -> ProtoResult<Zeroizing<Vec<u8>>> {
        let request = decode_accept_credential_offer_request(request_bytes)?;
        let canonical = encode_accept_credential_offer_request(&request)?;
        let launch_sha256 = crypto_sha2_256::digest(&canonical);
        let response = match self.execute(&request, launch_sha256.as_bytes()) {
            Ok(id) => pb::AcceptCredentialOfferResponse::default().with_outcome(
                pb::AcceptCredentialOfferResult::default()
                    .with_credential_id(id.as_str())
                    .into(),
            ),
            Err(error) => {
                let (failure, envelope) = error.into_proto();
                pb::AcceptCredentialOfferResponse::default()
                    .with_failure_reason(failure)
                    .with_outcome(Outcome::from(envelope))
            }
        };
        encode_accept_credential_offer_response(&response)
    }
}

struct OfferScope {
    holder: KeyHandleId,
    principal: OperationRequestDigest,
    admitted_at: UnixTimestamp,
}

impl OfferScope {
    fn acquire_current<'a>(
        &self,
        authority: &'a dyn CredentialOfferAuthority,
        wallet: &NonEmptyIdentifier,
    ) -> CredentialOfferResult<Box<dyn CredentialOfferPermit + 'a>> {
        let permit = authority.acquire(wallet)?;
        self.check(&*permit, wallet)?;
        Ok(permit)
    }

    fn check_current(
        &self,
        authority: &dyn CredentialOfferAuthority,
        wallet: &NonEmptyIdentifier,
    ) -> CredentialOfferResult<UnixTimestamp> {
        self.check(&*authority.acquire(wallet)?, wallet)
    }

    fn check(
        &self,
        permit: &dyn CredentialOfferPermit,
        wallet: &NonEmptyIdentifier,
    ) -> CredentialOfferResult<UnixTimestamp> {
        let now = permit.now()?;
        let lifecycle = permit.lifecycle();
        if lifecycle.wallet_instance_id() != wallet
            || permit.holder() != &self.holder
            || permit.principal_scope() != &self.principal
            || now < self.admitted_at
            || now < lifecycle.updated_at()
            || now >= permit.valid_until()
        {
            return Err(CredentialOfferError::authorization_denied());
        }
        ensure_wallet_operation_allowed(lifecycle, WalletOperation::BeginIssuance)?;
        Ok(now)
    }
}

#[cfg(test)]
#[path = "credential_offer_tests.rs"]
mod tests;
