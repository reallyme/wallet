// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Authenticated, one-use native Wallet Unit open over the provider contract.

use reallyme_wallet_lifecycle::{WalletLifecycleRecord, WalletLifecycleState};
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::convert::{unix_timestamp_from_proto, unix_timestamp_to_proto};
use reallyme_wallet_proto_codec::wallet_open::{
    decode_wallet_open_request, WALLET_OPEN_BINDING_BYTES,
};
use reallyme_wallet_runtime::{RuntimeErrorReason, WalletCoreRuntime, WalletRuntimeBackend};
use reallyme_wallet_types::{KeyHandleId, NonEmptyIdentifier, RecordRevision, UnixTimestamp};
use thiserror::Error;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::provider_backend::ProviderExchangeError;
use crate::provider_call_support::{provider_request, revision_to_proto};
use crate::{ProviderTransport, ProviderTransportErrorReason, SynchronousProtobufProviderBackend};

/// Upper bound on the life of an authenticated open reservation.
pub(crate) const MAX_OPEN_LIFETIME_SECONDS: i64 = 60;
pub(crate) type Binding = [u8; WALLET_OPEN_BINDING_BYTES];
pub(crate) type OpenResult<T> = Result<T, WalletOpenSessionError>;

/// Stable open-session failure without provider detail or holder identifiers.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("wallet open failed: {reason}")]
pub struct WalletOpenSessionError {
    /// Exact failure classification.
    pub reason: WalletOpenSessionErrorReason,
}

/// Failures at the authenticated Wallet open boundary.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WalletOpenSessionErrorReason {
    /// The command is malformed or exceeds its resource limits.
    #[error("invalid_request")]
    InvalidRequest,
    /// The installed provider does not offer authenticated open.
    #[error("unsupported")]
    Unsupported,
    /// Holder authorization, Wallet binding, or lifecycle was refused.
    #[error("denied")]
    Denied,
    /// The exact attempt or capability has already been consumed.
    #[error("replay")]
    Replay,
    /// The authenticated deadline has been reached.
    #[error("expired")]
    Expired,
    /// Trusted time or the bound storage state could not be established.
    #[error("unavailable")]
    Unavailable,
    /// The provider returned a malformed or mismatched open binding.
    #[error("invalid_provider_response")]
    InvalidProviderResponse,
}

impl From<WalletOpenSessionErrorReason> for pb::WalletOpenSessionErrorReason {
    fn from(reason: WalletOpenSessionErrorReason) -> Self {
        match reason {
            Reason::InvalidRequest => Self::InvalidRequest,
            Reason::Unsupported => Self::Unsupported,
            Reason::Denied => Self::Denied,
            Reason::Replay => Self::Replay,
            Reason::Expired => Self::Expired,
            Reason::Unavailable => Self::Unavailable,
            Reason::InvalidProviderResponse => Self::InvalidProviderResponse,
        }
    }
}

impl From<WalletOpenSessionError> for pb::OpenWalletSessionResponse {
    fn from(error: WalletOpenSessionError) -> Self {
        Self {
            outcome: Some(pb::open_wallet_session_response::Outcome::Error(
                pb::WalletOpenSessionErrorReason::from(error.reason).into(),
            )),
        }
    }
}

use WalletOpenSessionErrorReason as Reason;

pub(crate) const fn failure(reason: Reason) -> WalletOpenSessionError {
    WalletOpenSessionError { reason }
}

pub(crate) fn provider_error(error: ProviderExchangeError) -> WalletOpenSessionError {
    use pb::WalletProviderErrorReason as Rejection;

    failure(match error {
        // Only a correlated provider conflict proves the durable claim exists.
        ProviderExchangeError::Rejected(Rejection::IdempotencyConflict) => Reason::Replay,
        ProviderExchangeError::Rejected(Rejection::Expired) => Reason::Expired,
        ProviderExchangeError::Rejected(Rejection::UnsupportedCapability) => Reason::Unsupported,
        ProviderExchangeError::Rejected(
            Rejection::Rejected | Rejection::NotFound | Rejection::RevisionConflict,
        ) => Reason::Denied,
        ProviderExchangeError::Rejected(Rejection::Unavailable)
        | ProviderExchangeError::RequestInvalid
        | ProviderExchangeError::Transport(
            ProviderTransportErrorReason::Unavailable | ProviderTransportErrorReason::Rejected,
        ) => Reason::Unavailable,
        ProviderExchangeError::ResponseInvalid
        | ProviderExchangeError::Transport(ProviderTransportErrorReason::ResponseTooLarge)
        | ProviderExchangeError::Rejected(_) => Reason::InvalidProviderResponse,
    })
}

/// One-use open capability retained by the Wallet provider adapter.
///
/// Redemption consumes this handle, including on refusal or loss of the
/// provider response. The provider independently enforces durable one-use
/// consumption, so losing or restarting the adapter cannot restore the grant.
pub struct PendingWalletOpenSession<'a, T: ProviderTransport> {
    backend: &'a mut SynchronousProtobufProviderBackend<T>,
    grant: WalletOpenGrant,
    session: WalletOpenSession,
    observed_at: UnixTimestamp,
}

impl<T: ProviderTransport> ZeroizeOnDrop for PendingWalletOpenSession<'_, T> {}

/// Authenticated metadata from one completed Wallet Unit open.
///
/// This receipt grants no authority to use keys, access credentials, or
/// disclose claims. SDKs must obtain each such authorization independently.
#[derive(ZeroizeOnDrop)]
pub struct WalletOpenSession {
    wallet: NonEmptyIdentifier,
    holder: KeyHandleId,
    #[zeroize(skip)]
    lifecycle_revision: RecordRevision,
    expires_at: UnixTimestamp,
}

impl WalletOpenSession {
    /// Exact Wallet Unit authenticated at open.
    #[must_use]
    pub const fn wallet_instance_id(&self) -> &NonEmptyIdentifier {
        &self.wallet
    }

    /// Holder identity resolved by the trusted provider.
    #[must_use]
    pub const fn holder_key_handle_id(&self) -> &KeyHandleId {
        &self.holder
    }

    /// Exclusive deadline on the verification underlying the open receipt.
    #[must_use]
    pub const fn expires_at(&self) -> UnixTimestamp {
        self.expires_at
    }
}

impl From<&WalletOpenSession> for pb::OpenWalletSessionResponse {
    /// Project the redeemed session into the SDK's metadata-only response.
    fn from(session: &WalletOpenSession) -> Self {
        Self {
            outcome: Some(
                pb::OpenWalletSessionResult {
                    wallet_instance_id: session.wallet_instance_id().as_str().into(),
                    expires_at: unix_timestamp_to_proto(session.expires_at()).into(),
                }
                .into(),
            ),
        }
    }
}

impl<T: ProviderTransport> SynchronousProtobufProviderBackend<T> {
    /// Open the selected Wallet Unit and initialize its runtime for an SDK handle.
    ///
    /// The adapter owns the backend until both provider calls succeed. On
    /// failure it drops the backend, so no runtime or partially opened session
    /// can be returned and no capability can be retried by the caller.
    pub fn open_wallet_session_v1(
        mut self,
        request: &[u8],
    ) -> Result<(WalletCoreRuntime<Self>, WalletOpenSession), WalletOpenSessionError> {
        let receipt = self.acquire_wallet_open_session_v1(request)?.redeem()?;
        Ok((WalletCoreRuntime::new(self), receipt))
    }

    /// Authenticate a generated v1 open request for this executor's Wallet Unit.
    ///
    /// The provider authenticates the purpose-bound holder proof, reads the
    /// protected installation and consumes the attempt atomically. Wallet
    /// independently checks the current active lifecycle and trusted time
    /// around the provider exchange.
    pub fn acquire_wallet_open_session_v1(
        &mut self,
        bytes: &[u8],
    ) -> OpenResult<PendingWalletOpenSession<'_, T>> {
        if !self.descriptor.wallet_open {
            return Err(failure(Reason::Unsupported));
        }
        let open =
            decode_wallet_open_request(bytes).map_err(|_| failure(Reason::InvalidRequest))?;
        let wallet = self
            .wallet_instance_id
            .clone()
            .ok_or_else(|| failure(Reason::Denied))?;
        let (expected_revision, started_at) = self.open_observation(&wallet)?;
        let attempt = fixed(&open.attempt_id).ok_or_else(|| failure(Reason::InvalidRequest))?;
        let request = acquire_request(&wallet, open, expected_revision, started_at);
        let pb::wallet_provider_result::Result::AcquireWalletOpenSession(ref mut grant) = self
            .exchange(provider_request(request.into()))
            .map_err(provider_error)?
        else {
            return Err(failure(Reason::InvalidProviderResponse));
        };
        let grant = WalletOpenGrant::take(grant)?;
        let (latest_revision, observed_at) = self.open_observation(&wallet)?;
        let session = grant.validate(&wallet, &attempt, expected_revision, observed_at)?;
        check_current(&session, latest_revision, started_at, observed_at)?;

        Ok(PendingWalletOpenSession {
            backend: self,
            grant,
            session,
            observed_at,
        })
    }

    fn open_observation(
        &mut self,
        wallet: &NonEmptyIdentifier,
    ) -> OpenResult<(RecordRevision, UnixTimestamp)> {
        let (record, revision) = self
            .get_wallet_lifecycle_record(wallet)
            .map_err(|error| {
                failure(match error.reason {
                    RuntimeErrorReason::RecordNotFound => Reason::Denied,
                    _ => Reason::Unavailable,
                })
            })?
            .into_parts();
        let lifecycle = OpenLifecycleObservation::new(wallet, &record, revision)?;
        let now = self
            .trusted_now()
            .map_err(|_| failure(Reason::Unavailable))?;
        lifecycle.at(now)
    }
}

impl<T: ProviderTransport> PendingWalletOpenSession<'_, T> {
    /// Consume the open-only capability and return metadata after the exact
    /// holder, live lifecycle and protected installation are revalidated.
    pub fn redeem(self) -> OpenResult<WalletOpenSession> {
        let (revision, started_at) = self.backend.open_observation(&self.session.wallet)?;
        check_current(&self.session, revision, self.observed_at, started_at)?;
        let request = self.grant.redemption_request(started_at);
        let pb::wallet_provider_result::Result::RedeemWalletOpenSession(ref result) = self
            .backend
            .exchange(provider_request(request.into()))
            .map_err(provider_error)?
        else {
            return Err(failure(Reason::InvalidProviderResponse));
        };
        check_redemption_binding(&self.grant.binding, result)?;
        let (revision, completed_at) = self.backend.open_observation(&self.session.wallet)?;
        check_current(&self.session, revision, started_at, completed_at)?;
        Ok(self.session)
    }
}

pub(crate) struct OpenLifecycleObservation {
    revision: RecordRevision,
    updated_at: UnixTimestamp,
}

impl OpenLifecycleObservation {
    pub(crate) fn new(
        wallet: &NonEmptyIdentifier,
        record: &WalletLifecycleRecord,
        revision: RecordRevision,
    ) -> OpenResult<Self> {
        if record.wallet_instance_id() != wallet || record.state() != WalletLifecycleState::Active {
            return Err(failure(Reason::Denied));
        }
        Ok(Self {
            revision,
            updated_at: record.updated_at(),
        })
    }

    pub(crate) fn at(self, now: UnixTimestamp) -> OpenResult<(RecordRevision, UnixTimestamp)> {
        if now < self.updated_at {
            return Err(failure(Reason::Unavailable));
        }
        Ok((self.revision, now))
    }
}

pub(crate) fn acquire_request(
    wallet: &NonEmptyIdentifier,
    open: pb::OpenWalletSessionRequest,
    revision: RecordRevision,
    observed_at: UnixTimestamp,
) -> pb::AcquireWalletOpenSessionProviderRequest {
    pb::AcquireWalletOpenSessionProviderRequest {
        wallet_instance_id: wallet.as_str().into(),
        open: open.into(),
        lifecycle_revision: revision_to_proto(revision).into(),
        observed_at: unix_timestamp_to_proto(observed_at).into(),
    }
}

pub(crate) struct WalletOpenGrant {
    binding: pb::WalletOpenSessionBinding,
    capability: Zeroizing<Binding>,
}

impl ZeroizeOnDrop for WalletOpenGrant {}

impl WalletOpenGrant {
    pub(crate) fn take(
        response: &mut pb::AcquireWalletOpenSessionProviderResponse,
    ) -> OpenResult<Self> {
        let invalid = || failure(Reason::InvalidProviderResponse);
        let binding = response.binding.take().ok_or_else(invalid)?;
        let capability = fixed(&response.capability).ok_or_else(invalid)?;
        Ok(Self {
            binding,
            capability,
        })
    }

    pub(crate) fn validate(
        &self,
        wallet: &NonEmptyIdentifier,
        attempt: &Binding,
        revision: RecordRevision,
        observed_at: UnixTimestamp,
    ) -> OpenResult<WalletOpenSession> {
        validate_grant(wallet, attempt, revision, observed_at, &self.binding)
    }

    pub(crate) fn redemption_request(
        &self,
        observed_at: UnixTimestamp,
    ) -> pb::RedeemWalletOpenSessionProviderRequest {
        pb::RedeemWalletOpenSessionProviderRequest {
            binding: self.binding.clone().into(),
            capability: self.capability.to_vec().into(),
            observed_at: unix_timestamp_to_proto(observed_at).into(),
        }
    }
}

pub(crate) fn check_redemption_binding(
    binding: &pb::WalletOpenSessionBinding,
    response: &pb::RedeemWalletOpenSessionProviderResponse,
) -> OpenResult<()> {
    if response.binding.as_option() != Some(binding) {
        return Err(failure(Reason::InvalidProviderResponse));
    }
    Ok(())
}

fn validate_grant(
    wallet: &NonEmptyIdentifier,
    attempt: &Binding,
    revision: RecordRevision,
    observed_at: UnixTimestamp,
    binding: &pb::WalletOpenSessionBinding,
) -> OpenResult<WalletOpenSession> {
    let invalid = || failure(Reason::InvalidProviderResponse);
    if binding.wallet_instance_id.as_str() != wallet.as_str()
        || binding.attempt_id.as_slice() != attempt
        || binding
            .lifecycle_revision
            .as_option()
            .map(|revision| revision.value)
            != Some(revision.value())
        || fixed(&binding.installation_generation).is_none()
    {
        return Err(invalid());
    }
    let holder =
        KeyHandleId::try_from(binding.holder_key_handle_id.as_str()).map_err(|_| invalid())?;
    let authenticated_at =
        unix_timestamp_from_proto(binding.authenticated_at.as_option().ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
    let expires_at = unix_timestamp_from_proto(binding.expires_at.as_option().ok_or_else(invalid)?)
        .map_err(|_| invalid())?;
    let lifetime = expires_at
        .as_seconds()
        .checked_sub(authenticated_at.as_seconds())
        .ok_or_else(invalid)?;
    if authenticated_at > observed_at || !(1..=MAX_OPEN_LIFETIME_SECONDS).contains(&lifetime) {
        return Err(invalid());
    }
    Ok(WalletOpenSession {
        wallet: wallet.clone(),
        holder,
        lifecycle_revision: revision,
        expires_at,
    })
}

pub(crate) fn check_current(
    session: &WalletOpenSession,
    revision: RecordRevision,
    previous: UnixTimestamp,
    now: UnixTimestamp,
) -> OpenResult<()> {
    if now < previous {
        return Err(failure(Reason::Unavailable));
    }
    if now >= session.expires_at {
        return Err(failure(Reason::Expired));
    }
    if revision != session.lifecycle_revision {
        return Err(failure(Reason::Denied));
    }
    Ok(())
}

pub(crate) fn fixed(bytes: &[u8]) -> Option<Zeroizing<Binding>> {
    let value = Zeroizing::new(Binding::try_from(bytes).ok()?);
    (*value != [0; WALLET_OPEN_BINDING_BYTES]).then_some(value)
}
