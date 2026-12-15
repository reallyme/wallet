// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Host-side policy for the v1 Wallet open provider methods.

use crypto_core::RngOutputKind;
use crypto_csprng::{generate_bytes, SecureRandom};
use reallyme_wallet_lifecycle::WalletLifecycleState;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::convert::{unix_timestamp_from_proto, unix_timestamp_to_proto};
use reallyme_wallet_proto_codec::wallet_open::{
    validate_wallet_open_request, WALLET_OPEN_BINDING_BYTES,
};
use reallyme_wallet_types::{KeyHandleId, NonEmptyIdentifier, RecordRevision, UnixTimestamp};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::open_wallet_session::{fixed, MAX_OPEN_LIFETIME_SECONDS};
use crate::provider_call_support::revision_to_proto;
use crate::{ProviderExecutorId, WalletOpenSessionError, WalletOpenSessionErrorReason as Reason};

type BindingBytes = [u8; WALLET_OPEN_BINDING_BYTES];
type OpenResult<T> = Result<T, WalletOpenSessionError>;

/// Holder authorization verified against the exact Wallet Unit and open attempt.
#[derive(ZeroizeOnDrop)]
pub struct VerifiedWalletOpenHolder {
    /// Holder key handle selected by the trusted authentication mechanism.
    pub holder: KeyHandleId,
    /// Trusted time of the purpose-bound holder authentication.
    pub authenticated_at: UnixTimestamp,
    /// Exclusive trusted deadline from the verified authorization.
    pub expires_at: UnixTimestamp,
}

/// Authenticated live state from the selected installation under current holder authority.
pub struct WalletOpenInstallation {
    /// Lifecycle record's exact revision from the protected store.
    pub lifecycle_revision: RecordRevision,
    /// Lifecycle state from the matching revision.
    pub lifecycle_state: WalletLifecycleState,
    /// Trusted installation identifier authenticated by the store's rollback anchor.
    pub generation: Zeroizing<BindingBytes>,
    /// Trusted time read for this transaction.
    pub now: UnixTimestamp,
}

impl ZeroizeOnDrop for WalletOpenInstallation {}

/// One guarded writer transaction on a selected protected Wallet Unit.
///
/// All access stays scoped to the authenticated host session. The implementation
/// binds the numeric executor ID to that session and prevents its reuse within
/// the protected journal while its grants remain live.
pub trait WalletOpenProviderTransaction {
    /// Authenticate a purpose-bound open proof for this exact Wallet and attempt.
    ///
    /// Resolve the holder key from the host's trusted authentication state.
    /// Require integrity, freshness and exact purpose, Wallet Unit and attempt
    /// binding before exposing the holder. Caller-supplied identifiers are claims.
    fn authenticate_open_holder(
        &mut self,
        wallet: &NonEmptyIdentifier,
        attempt: &BindingBytes,
        proof: &[u8],
    ) -> OpenResult<VerifiedWalletOpenHolder>;

    /// Reauthenticate the current holder and read the live protected installation.
    ///
    /// Use the same writer snapshot as the replay mutation. Fail if holder
    /// authority, trusted time, or the storage authentication and independent
    /// rollback anchor cannot be established for the exact unit.
    fn observe_open_installation(
        &mut self,
        wallet: &NonEmptyIdentifier,
        holder: &KeyHandleId,
    ) -> OpenResult<WalletOpenInstallation>;

    /// Atomically claim the attempt and register this exact grant.
    ///
    /// The claim covers the Wallet and attempt through the proof expiry, even
    /// when redemption never begins. Reject a repeated attempt with `Replay`.
    /// Bound retained state and prune expired claims only with trusted
    /// rollback-protected time. Exhaustion or an uncertain write fails closed.
    fn claim_open_attempt(
        &mut self,
        executor: ProviderExecutorId,
        binding: &pb::WalletOpenSessionBinding,
        capability: &BindingBytes,
    ) -> OpenResult<()>;

    /// Consume the registered grant, checking its exact binding and executor.
    ///
    /// Authenticate stored data, compare the capability in constant time,
    /// and persist consumption before returning. Return `Replay` for an exact
    /// spent grant. Unknown or mismatched grants are denied. Preserve the
    /// independent attempt claim through its original expiry.
    /// A host offering session control must also insert the matching initial
    /// session record in this transaction, using its trusted redemption time.
    fn consume_open_grant(
        &mut self,
        executor: ProviderExecutorId,
        binding: &pb::WalletOpenSessionBinding,
        capability: &BindingBytes,
    ) -> OpenResult<()>;
}

/// Protected transaction boundary used by the production host.
pub trait WalletOpenProviderStore {
    /// Return the operation's result only after its guarded commit succeeds.
    ///
    /// Recheck the exact holder lease, active revision, installation generation
    /// and exclusive expiry at the commit boundary. Serialize readers and
    /// writers as needed across processes. A lost response or uncertain commit
    /// must never restore a durably consumed claim.
    fn transact_open<T>(
        &mut self,
        operation: impl FnOnce(&mut dyn WalletOpenProviderTransaction) -> OpenResult<T>,
    ) -> OpenResult<T>;
}

/// Run provider method 1006 for the Wallet Unit selected by the trusted host.
pub fn acquire_wallet_open(
    store: &mut impl WalletOpenProviderStore,
    random: &mut impl SecureRandom,
    wallet: &NonEmptyIdentifier,
    executor: ProviderExecutorId,
    request: &pb::AcquireWalletOpenSessionProviderRequest,
) -> OpenResult<pb::AcquireWalletOpenSessionProviderResponse> {
    let open = request.open.as_option().ok_or_else(invalid)?;
    validate_wallet_open_request(open).map_err(|_| invalid())?;
    let attempt = fixed(&open.attempt_id).ok_or_else(invalid)?;
    let revision = revision(request.lifecycle_revision.as_option())?;
    let observed_at = timestamp(request.observed_at.as_option())?;
    if request.wallet_instance_id.as_str() != wallet.as_str() {
        return Err(failure(Reason::Denied));
    }

    store.transact_open(|transaction| {
        let verified =
            transaction.authenticate_open_holder(wallet, &attempt, &open.holder_authorization)?;
        let installation = transaction.observe_open_installation(wallet, &verified.holder)?;
        check_live(&installation, revision, observed_at)?;
        check_deadline(
            verified.authenticated_at,
            verified.expires_at,
            installation.now,
        )?;
        let capability =
            generate_bytes::<WALLET_OPEN_BINDING_BYTES>(random, RngOutputKind::Generic)
                .map_err(|_| failure(Reason::Unavailable))?;
        if *capability.as_bytes() == [0; WALLET_OPEN_BINDING_BYTES] {
            return Err(failure(Reason::Unavailable));
        }
        let binding = pb::WalletOpenSessionBinding {
            wallet_instance_id: wallet.as_str().into(),
            holder_key_handle_id: verified.holder.as_str().into(),
            attempt_id: attempt.to_vec().into(),
            lifecycle_revision: revision_to_proto(revision).into(),
            installation_generation: installation.generation.to_vec().into(),
            authenticated_at: unix_timestamp_to_proto(verified.authenticated_at).into(),
            expires_at: unix_timestamp_to_proto(verified.expires_at).into(),
        };
        transaction.claim_open_attempt(executor, &binding, capability.as_bytes())?;
        Ok(pb::AcquireWalletOpenSessionProviderResponse {
            binding: binding.into(),
            capability: capability.as_bytes().to_vec().into(),
        })
    })
}

/// Run provider method 1007 and release its binding after durable consumption.
pub fn redeem_wallet_open(
    store: &mut impl WalletOpenProviderStore,
    wallet: &NonEmptyIdentifier,
    executor: ProviderExecutorId,
    request: &pb::RedeemWalletOpenSessionProviderRequest,
) -> OpenResult<pb::RedeemWalletOpenSessionProviderResponse> {
    let binding = request.binding.as_option().ok_or_else(invalid)?;
    let capability = fixed(&request.capability).ok_or_else(invalid)?;
    let generation = fixed(&binding.installation_generation).ok_or_else(invalid)?;
    fixed(&binding.attempt_id).ok_or_else(invalid)?;
    let holder =
        KeyHandleId::try_from(binding.holder_key_handle_id.as_str()).map_err(|_| invalid())?;
    let revision = revision(binding.lifecycle_revision.as_option())?;
    let observed_at = timestamp(request.observed_at.as_option())?;
    let authenticated_at = timestamp(binding.authenticated_at.as_option())?;
    let expires_at = timestamp(binding.expires_at.as_option())?;
    if binding.wallet_instance_id.as_str() != wallet.as_str() {
        return Err(failure(Reason::Denied));
    }

    store.transact_open(|transaction| {
        let installation = transaction.observe_open_installation(wallet, &holder)?;
        check_live(&installation, revision, observed_at)?;
        check_deadline(authenticated_at, expires_at, installation.now)?;
        if installation.generation.as_slice() != generation.as_slice() {
            return Err(failure(Reason::Denied));
        }
        transaction.consume_open_grant(executor, binding, &capability)?;
        Ok(pb::RedeemWalletOpenSessionProviderResponse {
            binding: binding.clone().into(),
        })
    })
}

/// Encode open transaction failures in the provider envelope's v1 vocabulary.
impl From<WalletOpenSessionError> for pb::WalletProviderErrorReason {
    fn from(error: WalletOpenSessionError) -> Self {
        match error.reason {
            Reason::InvalidRequest => Self::InvalidRequest,
            Reason::Unsupported => Self::UnsupportedCapability,
            Reason::Denied => Self::Rejected,
            Reason::Replay => Self::IdempotencyConflict,
            Reason::Expired => Self::Expired,
            Reason::Unavailable | Reason::InvalidProviderResponse => Self::Unavailable,
        }
    }
}

fn revision(revision: Option<&pb::RecordRevision>) -> OpenResult<RecordRevision> {
    match revision {
        Some(revision) if revision.value != 0 => Ok(RecordRevision::new(revision.value)),
        _ => Err(invalid()),
    }
}

fn timestamp(value: Option<&pb::UnixTimestamp>) -> OpenResult<UnixTimestamp> {
    unix_timestamp_from_proto(value.ok_or_else(invalid)?).map_err(|_| invalid())
}

fn check_live(
    installation: &WalletOpenInstallation,
    revision: RecordRevision,
    observed_at: UnixTimestamp,
) -> OpenResult<()> {
    if installation.lifecycle_state != WalletLifecycleState::Active
        || installation.lifecycle_revision != revision
    {
        return Err(failure(Reason::Denied));
    }
    if installation.now < observed_at || *installation.generation == [0; WALLET_OPEN_BINDING_BYTES]
    {
        return Err(failure(Reason::Unavailable));
    }
    Ok(())
}

fn check_deadline(
    authenticated_at: UnixTimestamp,
    expires_at: UnixTimestamp,
    now: UnixTimestamp,
) -> OpenResult<()> {
    let lifetime = expires_at
        .as_seconds()
        .checked_sub(authenticated_at.as_seconds())
        .ok_or_else(|| failure(Reason::Denied))?;
    if now < authenticated_at || !(1..=MAX_OPEN_LIFETIME_SECONDS).contains(&lifetime) {
        return Err(failure(Reason::Denied));
    }
    if now >= expires_at {
        return Err(failure(Reason::Expired));
    }
    Ok(())
}

const fn failure(reason: Reason) -> WalletOpenSessionError {
    WalletOpenSessionError { reason }
}

const fn invalid() -> WalletOpenSessionError {
    failure(Reason::InvalidRequest)
}
