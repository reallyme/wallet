// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Authenticated Wallet Unit open over correlated asynchronous provider turns.

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::{
    convert::{unix_timestamp_from_proto, wallet_lifecycle_record_from_proto},
    decode::decode_wallet_provider_response,
    encode::encode_wallet_provider_request,
    wallet_open::{decode_wallet_open_request, encode_wallet_open_response},
};
use reallyme_wallet_types::{NonEmptyIdentifier, RecordRevision, UnixTimestamp};
use zeroize::Zeroizing;

use crate::open_wallet_session::{
    acquire_request, check_current, check_redemption_binding, failure, fixed, provider_error,
    Binding, OpenLifecycleObservation, OpenResult, WalletOpenGrant, WalletOpenSession,
    WalletOpenSessionError, WalletOpenSessionErrorReason as Reason,
};
use crate::provider_backend::{take_correlated_provider_result, ProviderExchangeError};
use crate::provider_call_support::{provider_request, require_revision};
use crate::{
    validate_provider_descriptor, ProviderContractErrorReason, ProviderExecutorId,
    ProviderInvocationMode, ProviderMethod, ProviderRequestSequence,
};

use pb::wallet_provider_request::Request;
use pb::wallet_provider_result::Result as ProviderResult;

// Open responses contain only bounded lifecycle metadata, time or a binding.
// Credential-sized provider responses are never needed for these turns.
const MAX_OPEN_PROVIDER_RESPONSE_BYTES: usize = 4_096;

enum Next {
    Acquire(pb::OpenWalletSessionRequest),
    Redeem {
        grant: WalletOpenGrant,
        attempt: Zeroizing<Binding>,
        expected_revision: RecordRevision,
        started_at: UnixTimestamp,
    },
    Complete {
        session: WalletOpenSession,
        observed_at: UnixTimestamp,
    },
}

enum Step {
    Lifecycle(Next),
    Time(Next, OpenLifecycleObservation),
    Acquire {
        attempt: Zeroizing<Binding>,
        expected_revision: RecordRevision,
        started_at: UnixTimestamp,
    },
    Redeem {
        session: WalletOpenSession,
        observed_at: UnixTimestamp,
    },
}

struct Turn {
    step: Step,
    request: pb::WalletProviderRequest,
    wire: Zeroizing<Vec<u8>>,
}

/// One authenticated v1 Wallet Open invocation with an asynchronous host.
///
/// The host dispatches each provider turn once and returns its correlated
/// response. If delivery is uncertain, drop the invocation. The protected
/// provider journal independently preserves attempt and grant consumption.
pub struct WalletOpenSessionExecutor {
    wallet: NonEmptyIdentifier,
    sequence: ProviderRequestSequence,
    pending: Option<Turn>,
    response: Option<Zeroizing<Vec<u8>>>,
}

impl WalletOpenSessionExecutor {
    /// Start Open for the exact Wallet Unit selected by the trusted host.
    /// The host supplies a distinct executor ID bound to this invocation.
    pub fn new(
        descriptor: &pb::WalletProviderDescriptor,
        executor_id: ProviderExecutorId,
        wallet: NonEmptyIdentifier,
        request: &[u8],
    ) -> OpenResult<Self> {
        let descriptor =
            validate_provider_descriptor(descriptor, ProviderInvocationMode::AsynchronousHost)
                .map_err(|error| {
                    failure(match error.reason {
                        ProviderContractErrorReason::CapabilityMissing
                        | ProviderContractErrorReason::InvocationModeMismatch
                        | ProviderContractErrorReason::UnsupportedContractVersion => {
                            Reason::Unsupported
                        }
                        _ => Reason::InvalidProviderResponse,
                    })
                })?;
        if !descriptor.wallet_open {
            return Err(failure(Reason::Unsupported));
        }
        let open =
            decode_wallet_open_request(request).map_err(|_| failure(Reason::InvalidRequest))?;
        let mut executor = Self {
            wallet,
            sequence: ProviderRequestSequence::new(executor_id),
            pending: None,
            response: None,
        };
        executor.observe(Next::Acquire(open))?;
        Ok(executor)
    }

    /// Borrow the current generated provider request for the trusted host.
    #[must_use]
    pub fn provider_request(&self) -> Option<&[u8]> {
        self.pending.as_ref().map(|turn| turn.wire.as_slice())
    }

    /// Maximum size accepted for any reply in this invocation.
    #[must_use]
    pub const fn max_provider_response_bytes(&self) -> usize {
        MAX_OPEN_PROVIDER_RESPONSE_BYTES
    }

    /// Consume the pending turn and advance to the next turn or typed result.
    /// Malformed and mismatched replies terminate the invocation because the
    /// provider may already have committed a claim or redemption.
    pub fn provide_response(&mut self, wire: &[u8]) -> OpenResult<()> {
        let turn = self.pending.take().ok_or_else(invalid_provider)?;
        if let Err(error) = self.advance(turn, wire) {
            self.set_response(pb::OpenWalletSessionResponse::from(error))?;
        }
        Ok(())
    }

    /// Take the generated client completion bytes once. An open grant and the
    /// holder's authorization are confined to the provider exchange.
    pub fn take_response(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        self.response.take()
    }

    fn advance(&mut self, turn: Turn, wire: &[u8]) -> OpenResult<()> {
        if wire.len() > MAX_OPEN_PROVIDER_RESPONSE_BYTES {
            return Err(invalid_provider());
        }
        let response = decode_wallet_provider_response(wire).map_err(|_| invalid_provider())?;
        let mut result = take_correlated_provider_result(&turn.request, response)
            .map_err(|error| turn_error(&turn.step, error))?;
        match (turn.step, &mut result) {
            (Step::Lifecycle(next), ProviderResult::GetWalletLifecycle(response)) => {
                let unavailable = || failure(Reason::Unavailable);
                let record = wallet_lifecycle_record_from_proto(
                    response.record.as_option().ok_or_else(unavailable)?,
                )
                .map_err(|_| unavailable())?;
                let revision =
                    require_revision(&response.revision, ProviderMethod::GetWalletLifecycle)
                        .map_err(|_| unavailable())?;
                let lifecycle = OpenLifecycleObservation::new(&self.wallet, &record, revision)?;
                self.schedule(
                    Step::Time(next, lifecycle),
                    pb::ReadTrustedTimeProviderRequest::default().into(),
                )
            }
            (Step::Time(next, lifecycle), ProviderResult::ReadTrustedTime(response)) => {
                let unavailable = || failure(Reason::Unavailable);
                let now = unix_timestamp_from_proto(
                    response.observed_at.as_option().ok_or_else(unavailable)?,
                )
                .map_err(|_| unavailable())?;
                let (revision, observed_at) = lifecycle.at(now)?;
                self.advance_observation(next, revision, observed_at)
            }
            (
                Step::Acquire {
                    attempt,
                    expected_revision,
                    started_at,
                },
                ProviderResult::AcquireWalletOpenSession(response),
            ) => {
                let grant = WalletOpenGrant::take(response)?;
                self.observe(Next::Redeem {
                    grant,
                    attempt,
                    expected_revision,
                    started_at,
                })
            }
            (
                Step::Redeem {
                    session,
                    observed_at,
                },
                ProviderResult::RedeemWalletOpenSession(response),
            ) => {
                let Some(Request::RedeemWalletOpenSession(request)) = turn.request.request.as_ref()
                else {
                    return Err(invalid_provider());
                };
                check_redemption_binding(
                    request.binding.as_option().ok_or_else(invalid_provider)?,
                    response,
                )?;
                self.observe(Next::Complete {
                    session,
                    observed_at,
                })
            }
            _ => Err(invalid_provider()),
        }
    }

    fn advance_observation(
        &mut self,
        next: Next,
        revision: RecordRevision,
        now: UnixTimestamp,
    ) -> OpenResult<()> {
        match next {
            Next::Acquire(open) => {
                let attempt =
                    fixed(&open.attempt_id).ok_or_else(|| failure(Reason::InvalidRequest))?;
                let request = acquire_request(&self.wallet, open, revision, now);
                self.schedule(
                    Step::Acquire {
                        attempt,
                        expected_revision: revision,
                        started_at: now,
                    },
                    request.into(),
                )
            }
            Next::Redeem {
                grant,
                attempt,
                expected_revision,
                started_at,
            } => {
                let session = grant.validate(&self.wallet, &attempt, expected_revision, now)?;
                check_current(&session, revision, started_at, now)?;
                self.schedule(
                    Step::Redeem {
                        session,
                        observed_at: now,
                    },
                    grant.redemption_request(now).into(),
                )
            }
            Next::Complete {
                session,
                observed_at,
            } => {
                check_current(&session, revision, observed_at, now)?;
                self.set_response(pb::OpenWalletSessionResponse::from(&session))
            }
        }
    }

    fn observe(&mut self, next: Next) -> OpenResult<()> {
        let request = pb::GetWalletLifecycleProviderRequest {
            wallet_instance_id: self.wallet.as_str().into(),
        };
        self.schedule(Step::Lifecycle(next), request.into())
    }

    fn schedule(&mut self, step: Step, request: Request) -> OpenResult<()> {
        let mut request = provider_request(request);
        let unavailable = |_| failure(Reason::Unavailable);
        self.sequence.assign(&mut request).map_err(unavailable)?;
        let wire =
            encode_wallet_provider_request(&request).map_err(|_| failure(Reason::Unavailable))?;
        self.pending = Some(Turn {
            step,
            request,
            wire,
        });
        Ok(())
    }

    fn set_response(&mut self, response: pb::OpenWalletSessionResponse) -> OpenResult<()> {
        let wire =
            encode_wallet_open_response(&response).map_err(|_| failure(Reason::Unavailable))?;
        self.response = Some(wire);
        Ok(())
    }
}

fn turn_error(step: &Step, error: ProviderExchangeError) -> WalletOpenSessionError {
    match (step, error) {
        (
            Step::Lifecycle(_),
            ProviderExchangeError::Rejected(pb::WalletProviderErrorReason::NotFound),
        ) => failure(Reason::Denied),
        (Step::Lifecycle(_) | Step::Time(_, _), ProviderExchangeError::Rejected(_)) => {
            failure(Reason::Unavailable)
        }
        (_, error) => provider_error(error),
    }
}

const fn invalid_provider() -> WalletOpenSessionError {
    failure(Reason::InvalidProviderResponse)
}
