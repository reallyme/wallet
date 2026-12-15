// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use core::future::{ready, Future};
use core::pin::pin;
use core::task::{Context, Poll, Waker};

use reallyme_wallet_proto::generated::proto::reallyme::wallet::v1 as pb;
use reallyme_wallet_proto_codec::wallet_android_key_attestation::wallet_android_key_attestation_challenge;
use reallyme_wallet_proto_codec::wallet_android_key_attestation::PlatformKeySecurityLevel;
use reallyme_wallet_types::UnixTimestamp;

use crate::wallet_android_key_attestation::{
    consume_wallet_android_key_attestation_in_transaction,
    issue_wallet_android_key_attestation_in_transaction, verify_wallet_android_key_attestation,
    PendingWalletAndroidKeyAttestation, WalletAndroidKeyAttestationTransaction,
};
use crate::wallet_open_provider::WalletOpenInstallation;
use crate::wallet_session_provider::{
    VerifiedWalletUnlockHolder, WalletSessionResult, WalletSessionStore, WalletSessionTransaction,
};

use super::fixture::{revision, time, Random, Store, START};

type Reason = pb::WalletAndroidKeyAttestationErrorReason;
type Result<T> = core::result::Result<T, Reason>;

const TEE: PlatformKeySecurityLevel =
    PlatformKeySecurityLevel::PLATFORM_KEY_SECURITY_LEVEL_TRUSTED_EXECUTION_ENVIRONMENT;
// Reproducible, synthetic public points G and -G exercise the parity bit.
// In JDK 21 initialize AlgorithmParameters("EC") with ECGenParameterSpec("secp256r1").
// For each point use KeyFactory.getInstance("EC").generatePublic(new
// ECPublicKeySpec(point, spec)).getEncoded(), then MessageDigest("SHA-256").
// G = spec.getGenerator(), -G = (G.x, ((ECFieldFp) spec.getCurve().getField()).getP() - G.y).
const DEVICE_SPKI: &[u8] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1,
    0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d,
    0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe,
    0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b,
    0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
];
const SELECTED_SPKI: &[u8] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1,
    0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d,
    0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96, 0xb0, 0x1c, 0xbd, 0x1c, 0x01,
    0xe5, 0x80, 0x65, 0x71, 0x18, 0x14, 0xb5, 0x83, 0xf0, 0x61, 0xe9, 0xd4, 0x31, 0xcc, 0xa9, 0x94,
    0xce, 0xa1, 0x31, 0x34, 0x49, 0xbf, 0x97, 0xc8, 0x40, 0xae, 0x0a,
];
const DEVICE_DIGEST: [u8; 32] = [
    0x5c, 0xd2, 0x52, 0xfb, 0x0c, 0xe8, 0x93, 0x24, 0x36, 0xfa, 0xf8, 0xcc, 0xd1, 0x04, 0x09, 0x81,
    0xb8, 0x9e, 0xe4, 0xad, 0x6b, 0x9f, 0xe9, 0xe2, 0xa2, 0xb7, 0xe7, 0x1a, 0xac, 0xb2, 0x7c, 0xd3,
];
const SELECTED_DIGEST: [u8; 32] = [
    0x3f, 0xda, 0x76, 0x21, 0x62, 0x27, 0xff, 0x68, 0x74, 0x22, 0xfb, 0x55, 0x5d, 0x65, 0x93, 0x38,
    0xc6, 0x25, 0x77, 0xcb, 0xc3, 0xe5, 0x03, 0xdd, 0xdc, 0x34, 0xb7, 0xf6, 0xf1, 0xab, 0xbd, 0xe5,
];

struct AttestationTx<'a> {
    session: &'a mut dyn WalletSessionTransaction,
    grant: Option<&'a pb::WalletAndroidKeyAttestationGrantV1>,
    replacement: &'a mut Option<pb::WalletAndroidKeyAttestationGrantV1>,
    now: UnixTimestamp,
    live_key_authority: bool,
}

impl WalletSessionTransaction for AttestationTx<'_> {
    fn observe_installation(
        &mut self,
        binding: &pb::WalletOpenSessionBinding,
    ) -> WalletSessionResult<WalletOpenInstallation> {
        self.session.observe_installation(binding)
    }

    fn read_redeemed_session(
        &mut self,
        binding: &pb::WalletOpenSessionBinding,
    ) -> WalletSessionResult<Option<pb::WalletManagedSessionRecord>> {
        self.session.read_redeemed_session(binding)
    }

    fn authenticate_unlock_holder(
        &mut self,
        locked: &pb::WalletManagedSessionRecord,
        proof: &[u8],
    ) -> WalletSessionResult<VerifiedWalletUnlockHolder> {
        self.session.authenticate_unlock_holder(locked, proof)
    }

    fn replace_session(
        &mut self,
        expected: &pb::WalletManagedSessionRecord,
        replacement: &pb::WalletManagedSessionRecord,
    ) -> WalletSessionResult<()> {
        self.session.replace_session(expected, replacement)
    }
}

impl WalletAndroidKeyAttestationTransaction for AttestationTx<'_> {
    fn read_android_key_attestation_grant(
        &mut self,
        _: &pb::WalletAndroidKeyAttestationScopeV1,
    ) -> Result<Option<pb::WalletAndroidKeyAttestationGrantV1>> {
        Ok(self.grant.cloned())
    }

    fn authorize_android_key_attestation_issue(
        &mut self,
        _: &pb::WalletAndroidKeyAttestationScopeV1,
    ) -> Result<UnixTimestamp> {
        (self.live_key_authority && self.grant.is_none())
            .then_some(self.now)
            .ok_or(Reason::Denied)
    }

    fn create_android_key_attestation_grant(
        &mut self,
        grant: &pb::WalletAndroidKeyAttestationGrantV1,
        issued_at: UnixTimestamp,
    ) -> Result<()> {
        assert_eq!(self.now, issued_at);
        assert!(self.grant.is_none());
        *self.replacement = Some(grant.clone());
        Ok(())
    }

    fn authorize_android_key_attestation_consume(
        &mut self,
        _: &pb::WalletAndroidKeyAttestationScopeV1,
        selected_spki_sha256: &[u8; 32],
    ) -> Result<UnixTimestamp> {
        (self.live_key_authority && selected_spki_sha256 == &SELECTED_DIGEST)
            .then_some(self.now)
            .ok_or(Reason::Denied)
    }

    fn replace_android_key_attestation_grant(
        &mut self,
        previous: &pb::WalletAndroidKeyAttestationGrantV1,
        consumed: &pb::WalletAndroidKeyAttestationGrantV1,
    ) -> Result<()> {
        assert_eq!(self.grant, Some(previous));
        assert!(previous.consumed_at.as_option().is_none());
        assert!(consumed.consumed_at.as_option().is_some());
        *self.replacement = Some(consumed.clone());
        Ok(())
    }
}

fn draft_scope(session: pb::WalletOpenSessionBinding) -> pb::WalletAndroidKeyAttestationScopeV1 {
    pb::WalletAndroidKeyAttestationScopeV1::default()
        .with_wallet_provider_id("fixture-wallet-provider")
        .with_session(session)
        .with_session_revision(revision(1))
        .with_device_spki_sha256(DEVICE_DIGEST.to_vec())
        .with_selected_key_handle_id("fixture-hardware-key")
        .with_expires_at(pb::UnixTimestamp {
            seconds: START + 10,
        })
        .with_minimum_security_level(TEE)
}

fn complete_ready<T>(operation: impl Future<Output = Result<T>>) -> Result<T> {
    match pin!(operation).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => result,
        Poll::Pending => Err(Reason::Unavailable),
    }
}

fn pending(
    scope: pb::WalletAndroidKeyAttestationScopeV1,
) -> Result<PendingWalletAndroidKeyAttestation> {
    let expected = wallet_android_key_attestation_challenge(&scope).expect("fixture context");
    complete_ready(verify_wallet_android_key_attestation(
        scope,
        DEVICE_SPKI,
        SELECTED_SPKI,
        |challenge, key| {
            assert_eq!(*challenge, *expected);
            assert_eq!(key, SELECTED_SPKI);
            ready(Ok(TEE))
        },
    ))
}

fn consume(
    store: &mut Store,
    binding: &pb::WalletOpenSessionBinding,
    grant: &mut pb::WalletAndroidKeyAttestationGrantV1,
    pending: PendingWalletAndroidKeyAttestation,
    live_key_authority: bool,
) -> Result<pb::WalletAndroidKeyAttestationReceiptV1> {
    let mut replacement = None;
    let now = time(store.now);
    let result = store
        .transact_wallet_session(binding, |session| {
            Ok(consume_wallet_android_key_attestation_in_transaction(
                &mut AttestationTx {
                    session,
                    grant: Some(grant),
                    replacement: &mut replacement,
                    now,
                    live_key_authority,
                },
                pending,
            ))
        })
        .map_err(|_| Reason::Unavailable)??;
    *grant = replacement.expect("success requires the protected write");
    Ok(result)
}

fn issue(
    store: &mut Store,
    binding: &pb::WalletOpenSessionBinding,
    scope: pb::WalletAndroidKeyAttestationScopeV1,
) -> Result<pb::WalletAndroidKeyAttestationGrantV1> {
    let mut replacement = None;
    let now = time(store.now);
    let actual = store
        .transact_wallet_session(binding, |session| {
            Ok(issue_wallet_android_key_attestation_in_transaction(
                &mut AttestationTx {
                    session,
                    grant: None,
                    replacement: &mut replacement,
                    now,
                    live_key_authority: true,
                },
                &mut Random(9),
                scope,
                DEVICE_SPKI,
            ))
        })
        .map_err(|_| Reason::Unavailable)??;
    let grant = replacement.expect("success requires one issued grant");
    let issued_scope = grant.scope.as_option().expect("issued scope");
    assert_eq!(issued_scope.request_nonce.as_slice(), &[9; 32]);
    assert_eq!(
        *actual,
        *wallet_android_key_attestation_challenge(issued_scope).expect("recreate challenge")
    );
    Ok(grant)
}

#[test]
fn issuance_refuses_caller_nonce_and_cannot_release_before_commit() {
    let mut store = Store::new();
    let binding = store.open(1, &mut Random(3));
    let draft = draft_scope(binding.clone());
    assert_eq!(
        issue(
            &mut store,
            &binding,
            draft.clone().with_request_nonce(vec![7; 32])
        ),
        Err(Reason::InvalidRequest)
    );
    store.deny_release = true;
    assert_eq!(issue(&mut store, &binding, draft), Err(Reason::Unavailable));
}

#[test]
fn signed_proof_grant_can_be_consumed_once_and_never_released_after_failed_commit() {
    let mut store = Store::new();
    let binding = store.open(1, &mut Random(3));
    let mut grant = issue(&mut store, &binding, draft_scope(binding.clone())).expect("grant");
    let scope = grant.scope.as_option().expect("scope").clone();
    store.deny_release = true;
    assert_eq!(
        consume(
            &mut store,
            &binding,
            &mut grant,
            pending(scope.clone()).expect("verified"),
            true
        ),
        Err(Reason::Unavailable)
    );
    assert!(grant.consumed_at.as_option().is_none());
    store.deny_release = false;
    let receipt = consume(
        &mut store,
        &binding,
        &mut grant,
        pending(scope.clone()).expect("verified"),
        true,
    )
    .expect("consume while the session owns release authority");
    assert_eq!(receipt.verified_security_level.as_known(), Some(TEE));
    assert_eq!(receipt.request_nonce, scope.request_nonce);
    assert_eq!(receipt.selected_key_handle_id, scope.selected_key_handle_id);
    assert_eq!(
        receipt.attested_key_spki_sha256.as_slice(),
        &SELECTED_DIGEST
    );
    assert_eq!(grant.attested_key_spki_sha256.as_slice(), &SELECTED_DIGEST);
    assert_eq!(
        consume(
            &mut store,
            &binding,
            &mut grant,
            pending(scope).expect("verified"),
            true
        ),
        Err(Reason::Replay)
    );
}

#[test]
fn signed_proof_grant_refuses_wrong_key_foreign_scope_expiry_and_revoked_authority() {
    let mut store = Store::new();
    let binding = store.open(1, &mut Random(3));
    let mut grant = issue(&mut store, &binding, draft_scope(binding.clone())).expect("grant");
    let scope = grant.scope.as_option().expect("scope").clone();
    assert_eq!(
        complete_ready(verify_wallet_android_key_attestation(
            scope.clone(),
            SELECTED_SPKI,
            SELECTED_SPKI,
            |_, _| ready(Ok(TEE)),
        ))
        .err(),
        Some(Reason::InvalidRequest)
    );
    let wrong_selected_key = complete_ready(verify_wallet_android_key_attestation(
        scope.clone(),
        DEVICE_SPKI,
        DEVICE_SPKI,
        |_, _| ready(Ok(TEE)),
    ))
    .expect("fixture certificate verifier accepts the substituted key");
    assert_eq!(
        consume(&mut store, &binding, &mut grant, wrong_selected_key, true),
        Err(Reason::Denied)
    );
    let foreign = scope.clone().with_request_nonce(vec![8; 32]);
    assert_eq!(
        consume(
            &mut store,
            &binding,
            &mut grant,
            pending(foreign).expect("verified"),
            true
        ),
        Err(Reason::Denied)
    );
    assert_eq!(
        consume(
            &mut store,
            &binding,
            &mut grant,
            pending(scope.clone()).expect("verified"),
            false
        ),
        Err(Reason::Denied)
    );
    store.now = START + 10;
    assert_eq!(
        consume(
            &mut store,
            &binding,
            &mut grant,
            pending(scope).expect("verified"),
            true
        ),
        Err(Reason::Expired)
    );
    assert!(grant.consumed_at.as_option().is_none());
}

#[test]
fn malformed_device_or_selected_spki_never_reaches_the_certificate_verifier() {
    let mut store = Store::new();
    let binding = store.open(1, &mut Random(3));
    let grant = issue(&mut store, &binding, draft_scope(binding.clone())).expect("grant");
    let scope = grant.scope.as_option().expect("scope").clone();
    let mut invalid_point = SELECTED_SPKI.to_vec();
    invalid_point[27..].fill(0);
    let mut wrong_curve = SELECTED_SPKI.to_vec();
    wrong_curve[22] ^= 1;
    let mut trailing = SELECTED_SPKI.to_vec();
    trailing.push(0);
    for invalid in [
        &[][..],
        &SELECTED_SPKI[..90],
        &invalid_point,
        &wrong_curve,
        &trailing,
        &[0u8; 4096],
    ] {
        for (device, selected) in [(invalid, SELECTED_SPKI), (DEVICE_SPKI, invalid)] {
            let mut invoked = false;
            let outcome = complete_ready(verify_wallet_android_key_attestation(
                scope.clone(),
                device,
                selected,
                |_, _| {
                    invoked = true;
                    ready(Ok(TEE))
                },
            ));
            assert_eq!(outcome.err(), Some(Reason::InvalidRequest));
            assert!(!invoked);
        }
    }
}
