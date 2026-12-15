// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Turn a protected journal read into a verified and authorized activity page.

use crypto_aes256_gcm_siv::Aes256GcmSivNonce;
use crypto_csprng::SecureRandom;
use reallyme_wallet_lifecycle::{ensure_wallet_operation_allowed, WalletOperation};
use reallyme_wallet_log::verify_history_page;
use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::{
    convert::{
        unix_timestamp_from_proto, unix_timestamp_to_proto, wallet_lifecycle_record_from_proto,
    },
    policy_records::activity::{
        decode_wallet_activity_records, encode_read_wallet_activity_response,
        encode_wallet_activity_record, validate_read_wallet_activity_request,
        wallet_activity_history_cursor,
    },
    ProtoResult,
};
use reallyme_wallet_types::{HistoryPurpose, KeyHandleId, NonEmptyIdentifier, UnixTimestamp};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::activity_cursor::WalletActivityCursorKey;
use crate::inventory_list_cursor::generate_cursor_nonce;
use pb::{WalletActivityErrorReason as Reason, WalletActivityView as View};

const CURSOR_LIFETIME_SECONDS: i64 = 300;

/// Checked activity failure carrying only a stable generated reason.
#[derive(Debug, Error)]
#[error("wallet activity read failed")]
pub struct WalletActivityError {
    /// Stable reason for the activity response.
    pub reason: Reason,
}

/// Result of a guarded Wallet activity step.
pub type ActivityResult<T> = Result<T, WalletActivityError>;

pub(crate) const fn error(reason: Reason) -> WalletActivityError {
    WalletActivityError { reason }
}

/// One activity read with initial authority and any authenticated continuation.
pub struct WalletActivityReadPlan {
    wallet: NonEmptyIdentifier,
    view: View,
    page_size: u32,
    grant: ActivityGrant,
    continuation: Option<pb::WalletActivityCursorPayload>,
    nonce: Aes256GcmSivNonce,
}

impl WalletActivityReadPlan {
    /// Check the host grant and authenticate the caller's opaque continuation.
    pub fn new(
        wallet: NonEmptyIdentifier,
        request: &pb::ReadWalletActivityRequest,
        authorization: &pb::WalletActivityAuthorization,
        key: &WalletActivityCursorKey,
        random: &mut dyn SecureRandom,
    ) -> ActivityResult<Self> {
        validate_read_wallet_activity_request(request)
            .map_err(|_| error(Reason::ProviderInvalidResponse))?;
        let view = request
            .view
            .as_known()
            .filter(|view| *view != View::Unspecified)
            .ok_or_else(|| error(Reason::ProviderInvalidResponse))?;
        let grant = ActivityGrant::new(&wallet, view, authorization)?;
        // Entropy can block. Obtain it before the guarded provider read and
        // the final authorization check so page release needs no host call.
        let nonce =
            generate_cursor_nonce(random).map_err(|_| error(Reason::ProviderUnavailable))?;
        let mut plan = Self {
            wallet,
            view,
            page_size: request.page_size,
            grant,
            continuation: None,
            nonce,
        };
        if !request.cursor.is_empty() {
            let cursor = key.open(&plan.scope(), &request.cursor)?;
            check_cursor_time(&cursor, plan.grant.observed_at)?;
            plan.continuation = Some(cursor);
        }
        Ok(plan)
    }

    /// Ask the host for the contiguous page within the authorized journal.
    #[must_use]
    pub fn provider_request(&self) -> pb::ReadWalletActivityProviderRequest {
        let (snapshot, after) = self
            .continuation
            .as_ref()
            .map_or_else(Default::default, |cursor| {
                (cursor.snapshot.clone(), cursor.after.clone())
            });
        pb::ReadWalletActivityProviderRequest {
            wallet_instance_id: self.wallet.as_str().into(),
            holder_key_handle_id: self.grant.holder.as_str().into(),
            grant_scope: self.grant.scope.to_vec().into(),
            view: self.view.into(),
            page_size: self.page_size,
            snapshot,
            after,
        }
    }

    /// Check refreshed authority, validate the entire chain page, then project it.
    pub fn finish(
        self,
        response: &pb::ReadWalletActivityProviderResponse,
        key: &WalletActivityCursorKey,
    ) -> ActivityResult<pb::WalletActivityPage> {
        let invalid = || error(Reason::ProviderInvalidResponse);
        let current = ActivityGrant::new(
            &self.wallet,
            self.view,
            response.authorization.as_option().ok_or_else(invalid)?,
        )?;
        if self.grant.holder != current.holder
            || !bool::from(self.grant.scope.as_slice().ct_eq(current.scope.as_slice()))
        {
            return Err(error(Reason::AuthorizationDenied));
        }
        if current.observed_at < self.grant.observed_at {
            return Err(error(Reason::ProviderUnavailable));
        }
        self.grant.require_current(current.observed_at)?;
        let (issued_at, valid_until) = self.cursor_window(&current)?;
        let snapshot = response.snapshot.as_option().ok_or_else(invalid)?;
        let after = match &self.continuation {
            Some(cursor) => {
                if cursor.snapshot.as_option() != Some(snapshot) {
                    return Err(error(Reason::SnapshotUnavailable));
                }
                cursor.after.as_option().ok_or_else(invalid)?
            }
            None => snapshot.origin.as_option().ok_or_else(invalid)?,
        };
        if u32::try_from(response.records.len()).map_or(true, |count| count > self.page_size) {
            return Err(invalid());
        }
        let cursor = wallet_activity_history_cursor(snapshot, after, self.page_size)
            .map_err(|_| invalid())?;
        let records = decode_wallet_activity_records(&response.records)
            .map_err(|_| error(Reason::InvalidChain))?;
        let next =
            verify_history_page(&cursor, &records).map_err(|_| error(Reason::InvalidChain))?;
        let verified_through = pb::WalletActivityPosition {
            sequence: next.after_sequence,
            entry_hash: next.after_hash.to_vec().into(),
        };
        let next_cursor = if next.after_sequence < next.through_sequence {
            key.seal(
                &self.scope(),
                &pb::WalletActivityCursorPayload {
                    snapshot: Some(snapshot.clone()).into(),
                    after: Some(verified_through.clone()).into(),
                    issued_at: Some(unix_timestamp_to_proto(issued_at)).into(),
                    valid_until: Some(unix_timestamp_to_proto(valid_until)).into(),
                },
                self.nonce,
            )?
        } else {
            Default::default()
        };
        // Purpose selection happens after every record, including omitted
        // records, has contributed to the verified continuation position.
        let records = records
            .iter()
            .filter(|record| match self.view {
                View::Issuance => record.purpose == HistoryPurpose::Issuance,
                View::Presentation => record.purpose == HistoryPurpose::Presentation,
                _ => true,
            })
            .map(encode_wallet_activity_record)
            .collect::<ProtoResult<Vec<_>>>()
            .map_err(|_| error(Reason::InvalidChain))?;
        Ok(pb::WalletActivityPage {
            view: self.view.into(),
            snapshot: Some(snapshot.clone()).into(),
            verified_through: Some(verified_through).into(),
            records: records.into(),
            next_cursor,
        })
    }

    fn scope(&self) -> pb::WalletActivityCursorScope {
        let wallet = crypto_sha2_256::digest(self.wallet.as_str().as_bytes());
        let holder = crypto_sha2_256::digest(self.grant.holder.as_str().as_bytes());
        pb::WalletActivityCursorScope {
            wallet_instance_sha256: wallet.as_bytes().to_vec().into(),
            holder_key_handle_sha256: holder.as_bytes().to_vec().into(),
            grant_scope: self.grant.scope.to_vec().into(),
            view: self.view.into(),
            page_size: self.page_size,
        }
    }

    fn cursor_window(
        &self,
        current: &ActivityGrant,
    ) -> ActivityResult<(UnixTimestamp, UnixTimestamp)> {
        let (issued, deadline) = if let Some(cursor) = &self.continuation {
            check_cursor_time(cursor, current.observed_at)?
        } else {
            let issued = self.grant.observed_at;
            let max = issued
                .as_seconds()
                .checked_add(CURSOR_LIFETIME_SECONDS)
                .and_then(|seconds| UnixTimestamp::from_seconds(seconds).ok())
                .ok_or_else(|| error(Reason::ProviderUnavailable))?;
            (issued, max)
        };
        let deadline = deadline
            .min(self.grant.valid_until)
            .min(current.valid_until);
        if current.observed_at >= deadline {
            return Err(error(Reason::CursorExpired));
        }
        Ok((issued, deadline))
    }
}

struct ActivityGrant {
    holder: KeyHandleId,
    scope: Zeroizing<[u8; 32]>,
    observed_at: UnixTimestamp,
    valid_until: UnixTimestamp,
}

impl ActivityGrant {
    fn new(
        wallet: &NonEmptyIdentifier,
        view: View,
        authorization: &pb::WalletActivityAuthorization,
    ) -> ActivityResult<Self> {
        let invalid = || error(Reason::ProviderInvalidResponse);
        let lifecycle = wallet_lifecycle_record_from_proto(
            authorization.lifecycle.as_option().ok_or_else(invalid)?,
        )
        .map_err(|_| invalid())?;
        if lifecycle.wallet_instance_id() != wallet || authorization.view.as_known() != Some(view) {
            return Err(error(Reason::AuthorizationDenied));
        }
        ensure_wallet_operation_allowed(&lifecycle, WalletOperation::ReadWalletRecords)
            .map_err(|_| error(Reason::AuthorizationDenied))?;
        let holder = KeyHandleId::try_from(authorization.holder_key_handle_id.as_str())
            .map_err(|_| invalid())?;
        let scope = Zeroizing::new(
            <[u8; 32]>::try_from(authorization.grant_scope.as_slice()).map_err(|_| invalid())?,
        );
        let observed_at = time(
            authorization.observed_at.as_option(),
            Reason::ProviderInvalidResponse,
        )?;
        let valid_until = time(
            authorization.valid_until.as_option(),
            Reason::ProviderInvalidResponse,
        )?;
        if scope.iter().all(|byte| *byte == 0) || lifecycle.updated_at() > observed_at {
            return Err(invalid());
        }
        let grant = Self {
            holder,
            scope,
            observed_at,
            valid_until,
        };
        grant.require_current(observed_at)?;
        Ok(grant)
    }

    fn require_current(&self, now: UnixTimestamp) -> ActivityResult<()> {
        if now >= self.valid_until {
            return Err(error(Reason::AuthorizationExpired));
        }
        Ok(())
    }
}

fn time(timestamp: Option<&pb::UnixTimestamp>, reason: Reason) -> ActivityResult<UnixTimestamp> {
    unix_timestamp_from_proto(timestamp.ok_or_else(|| error(reason))?).map_err(|_| error(reason))
}

fn check_cursor_time(
    cursor: &pb::WalletActivityCursorPayload,
    now: UnixTimestamp,
) -> ActivityResult<(UnixTimestamp, UnixTimestamp)> {
    let issued = time(cursor.issued_at.as_option(), Reason::InvalidCursor)?;
    let deadline = time(cursor.valid_until.as_option(), Reason::InvalidCursor)?;
    if now < issued {
        return Err(error(Reason::InvalidCursor));
    }
    if now >= deadline {
        return Err(error(Reason::CursorExpired));
    }
    Ok((issued, deadline))
}

/// Encode one common typed client result for the activity views.
pub fn encode_wallet_activity_outcome(
    result: ActivityResult<pb::WalletActivityPage>,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    use pb::read_wallet_activity_response::Outcome;
    let outcome = match result {
        Ok(page) => page.into(),
        Err(error) => Outcome::Error(error.reason.into()),
    };
    encode_read_wallet_activity_response(&pb::ReadWalletActivityResponse {
        outcome: Some(outcome),
    })
}
