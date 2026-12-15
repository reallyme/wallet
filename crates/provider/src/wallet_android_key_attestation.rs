// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verify the selected Android key and consume the exact live Wallet grant.

use std::future::Future;

use crypto_core::RngOutputKind;
use crypto_csprng::{generate_bytes, SecureRandom};

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::convert::{unix_timestamp_from_proto, unix_timestamp_to_proto};
use reallyme_wallet_proto_codec::wallet_android_key_attestation::{
    wallet_android_key_attestation_challenge_for_device,
    wallet_android_key_attestation_spki_commitment, PlatformKeySecurityLevel,
};
use reallyme_wallet_proto_codec::wallet_open::WALLET_OPEN_BINDING_BYTES;
use reallyme_wallet_proto_codec::{ProtoError, ProtoErrorReason};
use reallyme_wallet_types::{RecordRevision, UnixTimestamp};
use zeroize::Zeroizing;

use crate::wallet_session_provider::{require_active, WalletSessionTransaction};

type Verification<T> = Result<T, pb::WalletAndroidKeyAttestationErrorReason>;
type Reason = pb::WalletAndroidKeyAttestationErrorReason;

const TRUSTED_ENVIRONMENT: PlatformKeySecurityLevel =
    PlatformKeySecurityLevel::PLATFORM_KEY_SECURITY_LEVEL_TRUSTED_EXECUTION_ENVIRONMENT;
const STRONGBOX: PlatformKeySecurityLevel =
    PlatformKeySecurityLevel::PLATFORM_KEY_SECURITY_LEVEL_STRONGBOX;

/// A configured verifier's result awaiting atomic consumption under Wallet authority.
pub struct PendingWalletAndroidKeyAttestation {
    scope: pb::WalletAndroidKeyAttestationScopeV1,
    security_level: PlatformKeySecurityLevel,
    selected_spki_sha256: Zeroizing<[u8; WALLET_OPEN_BINDING_BYTES]>,
}

/// Run the configured platform verifier before taking the Wallet writer lock.
///
/// The provider loads `scope` from an issued, protected grant and supplies a
/// trusted verifier configured for its provider, exact selected SPKI, and device
/// identity. The verifier authenticates the full certificate path and current
/// revocation status. Its output may only become a receipt through
/// [consume_wallet_android_key_attestation_in_transaction].
pub async fn verify_wallet_android_key_attestation<'key, F, Verify>(
    scope: pb::WalletAndroidKeyAttestationScopeV1,
    device_spki_der: &[u8],
    selected_key_spki_der: &'key [u8],
    verify: Verify,
) -> Verification<PendingWalletAndroidKeyAttestation>
where
    F: Future<Output = Verification<PlatformKeySecurityLevel>>,
    Verify: FnOnce(Zeroizing<[u8; WALLET_OPEN_BINDING_BYTES]>, &'key [u8]) -> F,
{
    let challenge = wallet_android_key_attestation_challenge_for_device(&scope, device_spki_der)
        .map_err(map_custody_error)?;
    let selected_spki_sha256 =
        wallet_android_key_attestation_spki_commitment(selected_key_spki_der)
            .map_err(map_custody_error)?;
    let tier = verify(challenge, selected_key_spki_der).await?;
    let adequate = match scope.minimum_security_level.as_known() {
        Some(TRUSTED_ENVIRONMENT) => matches!(tier, TRUSTED_ENVIRONMENT | STRONGBOX),
        Some(STRONGBOX) => tier == STRONGBOX,
        _ => false,
    };
    if !adequate {
        return Err(Reason::EvidenceRejected);
    }
    Ok(PendingWalletAndroidKeyAttestation {
        scope,
        security_level: tier,
        selected_spki_sha256,
    })
}

/// Grant operations within the same protected writer as the live session.
///
/// The holder, installation, provider, selected key, device and grant fences
/// must remain held through durable commit. Provider adapters must discard the
/// receipt on a failed or indeterminate commit.
pub trait WalletAndroidKeyAttestationTransaction: WalletSessionTransaction {
    /// Read the authenticated grant for the exact originally issued scope.
    fn read_android_key_attestation_grant(
        &mut self,
        scope: &pb::WalletAndroidKeyAttestationScopeV1,
    ) -> Verification<Option<pb::WalletAndroidKeyAttestationGrantV1>>;

    /// Check authority to reserve the requested logical key handle before
    /// generation, and observe independent trusted time in that same scope.
    fn authorize_android_key_attestation_issue(
        &mut self,
        scope: &pb::WalletAndroidKeyAttestationScopeV1,
    ) -> Verification<UnixTimestamp>;

    /// Atomically reserve the unused selected key handle and store its grant.
    fn create_android_key_attestation_grant(
        &mut self,
        grant: &pb::WalletAndroidKeyAttestationGrantV1,
        issued_at: UnixTimestamp,
    ) -> Verification<()>;

    /// Reauthorize the exact provider, holder, installation, and device.
    /// Resolve the reserved handle through protected custody and compare its
    /// current SPKI digest with the digest the certificate verifier checked.
    fn authorize_android_key_attestation_consume(
        &mut self,
        scope: &pb::WalletAndroidKeyAttestationScopeV1,
        selected_spki_sha256: &[u8; WALLET_OPEN_BINDING_BYTES],
    ) -> Verification<UnixTimestamp>;

    /// Compare the complete original grant and stage its consumed successor.
    /// A concurrent write, restoration, or failed authority check must fail
    /// closed without replacing the current grant.
    fn replace_android_key_attestation_grant(
        &mut self,
        previous: &pb::WalletAndroidKeyAttestationGrantV1,
        consumed: &pb::WalletAndroidKeyAttestationGrantV1,
    ) -> Verification<()>;
}

/// Stage a single-use grant before Android generates the key.
///
/// The host constructs the draft from its own authority and may set a stricter
/// expiry within the original Wallet session. This function owns nonce and
/// issue time. Release the challenge only after the protected transaction
/// commits the grant and key reservation under the same authority fence.
pub fn issue_wallet_android_key_attestation_in_transaction(
    transaction: &mut impl WalletAndroidKeyAttestationTransaction,
    random: &mut impl SecureRandom,
    mut scope: pb::WalletAndroidKeyAttestationScopeV1,
    device_spki_der: &[u8],
) -> Verification<Zeroizing<[u8; WALLET_OPEN_BINDING_BYTES]>> {
    if !scope.request_nonce.is_empty() || scope.issued_at.as_option().is_some() {
        return Err(Reason::InvalidRequest);
    }
    let session_time = active_session_time(transaction, &scope)?;
    let issued_at = transaction.authorize_android_key_attestation_issue(&scope)?;
    if issued_at < session_time {
        return Err(Reason::Unavailable);
    }
    let expires_at =
        unix_timestamp_from_proto(scope.expires_at.as_option().ok_or(Reason::InvalidRequest)?)
            .map_err(|_| Reason::InvalidRequest)?;
    if issued_at >= expires_at {
        return Err(Reason::Expired);
    }
    let nonce = generate_bytes::<WALLET_OPEN_BINDING_BYTES>(random, RngOutputKind::Generic)
        .map_err(|_| Reason::Unavailable)?;
    if *nonce.as_bytes() == [0; WALLET_OPEN_BINDING_BYTES] {
        return Err(Reason::Unavailable);
    }
    scope.request_nonce = nonce.as_bytes().to_vec().into();
    scope.issued_at = unix_timestamp_to_proto(issued_at).into();
    let challenge = wallet_android_key_attestation_challenge_for_device(&scope, device_spki_der)
        .map_err(map_custody_error)?;
    let grant = pb::WalletAndroidKeyAttestationGrantV1::default().with_scope(scope);
    transaction.create_android_key_attestation_grant(&grant, issued_at)?;
    Ok(challenge)
}

/// Stage the one-use verification receipt inside a protected Wallet transaction.
///
/// The caller releases it only after committing the same transaction with its
/// authority and trusted expiry checks held through that commit. Recheck the
/// actual active session revision after platform verification completes.
pub fn consume_wallet_android_key_attestation_in_transaction(
    transaction: &mut impl WalletAndroidKeyAttestationTransaction,
    pending: PendingWalletAndroidKeyAttestation,
) -> Verification<pb::WalletAndroidKeyAttestationReceiptV1> {
    let scope = &pending.scope;
    let session_time = active_session_time(transaction, scope)?;

    let previous = transaction
        .read_android_key_attestation_grant(scope)?
        .ok_or(Reason::Denied)?;
    if previous.scope.as_option() != Some(scope) {
        return Err(Reason::Denied);
    }
    let now = transaction
        .authorize_android_key_attestation_consume(scope, &pending.selected_spki_sha256)?;
    if now < session_time {
        return Err(Reason::Unavailable);
    }
    check_grant_at(scope, &previous, now)?;
    let mut consumed = previous.clone();
    consumed.consumed_at = unix_timestamp_to_proto(now).into();
    consumed.attested_key_spki_sha256 = pending.selected_spki_sha256.to_vec().into();
    transaction.replace_android_key_attestation_grant(&previous, &consumed)?;
    Ok(pb::WalletAndroidKeyAttestationReceiptV1::default()
        .with_verified_security_level(pending.security_level)
        .with_request_nonce(scope.request_nonce.clone())
        .with_selected_key_handle_id(scope.selected_key_handle_id.clone())
        .with_attested_key_spki_sha256(consumed.attested_key_spki_sha256.clone()))
}

fn active_session_time(
    transaction: &mut impl WalletAndroidKeyAttestationTransaction,
    scope: &pb::WalletAndroidKeyAttestationScopeV1,
) -> Verification<UnixTimestamp> {
    let session = scope.session.as_option().ok_or(Reason::InvalidRequest)?;
    let revision = scope
        .session_revision
        .as_option()
        .ok_or(Reason::InvalidRequest)?;
    if revision.value == 0 {
        return Err(Reason::InvalidRequest);
    }
    require_active(transaction, session, RecordRevision::new(revision.value)).map_err(|error| {
        match error.reason {
            pb::WalletSessionErrorReason::InvalidRequest => Reason::InvalidRequest,
            pb::WalletSessionErrorReason::Expired => Reason::Expired,
            pb::WalletSessionErrorReason::Unavailable => Reason::Unavailable,
            _ => Reason::Denied,
        }
    })
}

fn check_grant_at(
    scope: &pb::WalletAndroidKeyAttestationScopeV1,
    grant: &pb::WalletAndroidKeyAttestationGrantV1,
    now: UnixTimestamp,
) -> Verification<()> {
    let issued = unix_timestamp_from_proto(scope.issued_at.as_option().ok_or(Reason::Unavailable)?)
        .map_err(|_| Reason::Unavailable)?;
    let expires =
        unix_timestamp_from_proto(scope.expires_at.as_option().ok_or(Reason::Unavailable)?)
            .map_err(|_| Reason::Unavailable)?;
    if now < issued {
        return Err(Reason::Unavailable);
    }
    if now >= expires {
        return Err(Reason::Expired);
    }
    if let Some(consumed) = grant.consumed_at.as_option() {
        let consumed = unix_timestamp_from_proto(consumed).map_err(|_| Reason::Unavailable)?;
        if consumed < issued || consumed > now {
            return Err(Reason::Unavailable);
        }
        return Err(Reason::Replay);
    }
    Ok(())
}

fn map_custody_error(error: ProtoError) -> Reason {
    match error.reason {
        ProtoErrorReason::UnsupportedSchema => Reason::Unavailable,
        _ => Reason::InvalidRequest,
    }
}
